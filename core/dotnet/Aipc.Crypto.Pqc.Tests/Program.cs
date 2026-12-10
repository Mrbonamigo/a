using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.Crypto.Pqc;

if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: Aipc.Crypto.Pqc.Tests <aipc-authority-keys-exe>");
    return 64;
}

var rustExe = Path.GetFullPath(args[0]);
if (!File.Exists(rustExe))
{
    throw new FileNotFoundException("Missing aipc-authority-keys executable.", rustExe);
}

var messageText = "Visão operacional • verificação PQC ML-DSA-65 ↔ BouncyCastle";
var messageBytes = Encoding.UTF8.GetBytes(messageText);
var messageHex = Convert.ToHexStringLower(messageBytes);
var seed = RandomNumberGenerator.GetBytes(32);
var seedHex = Convert.ToHexStringLower(seed);

// 1. Rust signs raw ML-DSA-65 -> C# (BouncyCastle) derives public key & verifies.
var rustSignedOut = RunRustTool(rustExe, ["mldsa65-sign-raw", seedHex, messageHex]);
if (rustSignedOut.ExitCode != 0)
{
    throw new InvalidOperationException($"Rust mldsa65-sign-raw failed: {rustSignedOut.Stderr}");
}
using var rustJson = JsonDocument.Parse(rustSignedOut.Stdout);
var rustPubBytes = Convert.FromHexString(rustJson.RootElement.GetProperty("publicKeyHex").GetString()!);
var rustSigBytes = Convert.FromHexString(rustJson.RootElement.GetProperty("signatureHex").GetString()!);

var csPubBytes = PqcCrypto.DerivePublicKey(PqcCrypto.AlgMlDsa65, seed);
if (!CryptographicOperations.FixedTimeEquals(rustPubBytes, csPubBytes))
{
    throw new InvalidOperationException("Rust ML-DSA-65 and C# BouncyCastle derived different public keys for identical 32-byte seed.");
}
if (!PqcCrypto.VerifyRaw(PqcCrypto.AlgMlDsa65, csPubBytes, messageBytes, rustSigBytes))
{
    throw new InvalidOperationException("C# BouncyCastle failed to verify Rust ML-DSA-65 signature.");
}
var tamperedMessage = Encoding.UTF8.GetBytes("Visão operacional • verificação PQC ML-DSA-65 ! adulterada");
if (PqcCrypto.VerifyRaw(PqcCrypto.AlgMlDsa65, csPubBytes, tamperedMessage, rustSigBytes))
{
    throw new InvalidOperationException("C# BouncyCastle accepted tampered message under Rust ML-DSA-65 signature.");
}

// 2. C# signs raw ML-DSA-65 -> Rust (ml-dsa crate) verifies, and rejects 1-byte tamper.
var csSigBytes = PqcCrypto.SignRaw(PqcCrypto.AlgMlDsa65, seed, messageBytes);
var rustVerifyOk = RunRustTool(rustExe, ["mldsa65-verify-raw", Convert.ToHexStringLower(csPubBytes), messageHex, Convert.ToHexStringLower(csSigBytes)]);
if (rustVerifyOk.ExitCode != 0)
{
    throw new InvalidOperationException($"Rust mldsa65-verify-raw failed to verify C# ML-DSA-65 signature: {rustVerifyOk.Stderr}");
}
var tamperedSig = csSigBytes.ToArray();
tamperedSig[0] ^= 0xFF;
var rustVerifyBad = RunRustTool(rustExe, ["mldsa65-verify-raw", Convert.ToHexStringLower(csPubBytes), messageHex, Convert.ToHexStringLower(tamperedSig)]);
if (rustVerifyBad.ExitCode == 0)
{
    throw new InvalidOperationException("Rust accepted a 1-byte tampered C# ML-DSA-65 signature.");
}

// 3. Managed hybrid envelopes (ML-DSA-65 + SLH-DSA-SHA2-128s & ML-DSA-65 + ECDSA-P384-SHA384) + TrustStore pinning + AND-logic.
var slhBundle = PqcCrypto.GenerateKeyBundle("test-issuer", "k-pqc-1", [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);
var slhTrust = PqcCrypto.ToTrustStore(slhBundle);
var rogueBundle = PqcCrypto.GenerateKeyBundle("test-issuer", "k-pqc-1", [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);

var canonicalHash = CanonicalJson.Sha256Prefixed(new Dictionary<string, object>
{
    ["z"] = "acentuação-ç-é-ã",
    ["a"] = 42,
});
var slhSigs = PqcCrypto.SignEnvelope("aipc.test.v1", "v1", canonicalHash, slhBundle, [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);
if (!PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, slhSigs, slhTrust, "test-issuer"))
{
    throw new InvalidOperationException("Valid ML-DSA-65 + SLH-DSA-SHA2-128s envelope failed verification.");
}
if (PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, [slhSigs[0]], slhTrust, "test-issuer"))
{
    throw new InvalidOperationException("AND logic failed to reject stripped SLH-DSA signature.");
}
var rogueSigs = PqcCrypto.SignEnvelope("aipc.test.v1", "v1", canonicalHash, rogueBundle, [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);
if (PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, rogueSigs, slhTrust, "test-issuer"))
{
    throw new InvalidOperationException("Unpinned rogue key was incorrectly accepted.");
}

var hybridP384 = PqcCrypto.GenerateKeyBundle("obs-issuer", "k-obs-1", [PqcCrypto.AlgEcdsaP384Sha384, PqcCrypto.AlgMlDsa65]);
var hybridTrust = PqcCrypto.ToTrustStore(hybridP384);
var hybridSigs = PqcCrypto.SignEnvelope("aipc.obs.v3", "v3", canonicalHash, hybridP384, [PqcCrypto.AlgEcdsaP384Sha384, PqcCrypto.AlgMlDsa65]);
if (!PqcCrypto.VerifyEnvelope("aipc.obs.v3", "v3", canonicalHash, hybridSigs, hybridTrust, "obs-issuer"))
{
    throw new InvalidOperationException("Valid ECDSA-P384 + ML-DSA-65 envelope failed verification.");
}

// 4. Issuer binding: two issuers in one combined store cannot satisfy the AND together.
var otherIssuer = PqcCrypto.GenerateKeyBundle("other-issuer", "k-pqc-1", [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);
var otherSigs = PqcCrypto.SignEnvelope("aipc.test.v1", "v1", canonicalHash, otherIssuer, [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s]);
var combined = PqcCrypto.CombineTrustStores(slhTrust, PqcCrypto.ToTrustStore(otherIssuer));
var mixed = new[] { slhSigs.First(s => s.Alg == PqcCrypto.AlgMlDsa65), otherSigs.First(s => s.Alg == PqcCrypto.AlgSlhDsaSha2128s) };
if (PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, mixed, combined, "test-issuer")
    || PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, mixed, combined, "other-issuer")
    || PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1", canonicalHash, slhSigs, combined, ""))
{
    throw new InvalidOperationException("Signatures from two issuers satisfied one envelope, or an empty issuer was accepted.");
}
if (PqcCrypto.VerifyEnvelope("aipc.test.v1", "v1\nissuerId=x", canonicalHash, slhSigs, slhTrust, "test-issuer"))
{
    throw new InvalidOperationException("A line break in a signed field was accepted.");
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    schemaVersion = "aipc.lote6.pqc-interop-tests.v1",
    status = "passed",
    rustToCSharpMlDsa65 = true,
    cSharpToRustMlDsa65 = true,
    publicKeyBytes = csPubBytes.Length,
    signatureBytes = csSigBytes.Length,
    slhDsaSha2128sAndMlDsa65 = true,
    ecdsaP384AndMlDsa65 = true,
    ptBrCanonicalUtf8 = true,
}, PqcJson.Options));
return 0;

static (int ExitCode, string Stdout, string Stderr) RunRustTool(string exe, IReadOnlyList<string> toolArgs)
{
    var psi = new ProcessStartInfo(exe)
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
        CreateNoWindow = true,
    };
    foreach (var arg in toolArgs) psi.ArgumentList.Add(arg);
    using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {exe}");
    var stdout = proc.StandardOutput.ReadToEnd();
    var stderr = proc.StandardError.ReadToEnd();
    proc.WaitForExit();
    return (proc.ExitCode, stdout, stderr);
}
