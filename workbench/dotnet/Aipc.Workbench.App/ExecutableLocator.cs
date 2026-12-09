namespace Aipc.Workbench.App;

public static class ExecutableLocator
{
    public const string DevWorkspaceRootVariable = "AIPC_DEV_WORKSPACE_ROOT";
    private const string ReferenceLayoutMarker = "aipc.reference-edition.layout.";

    public static string? FindExecutable(
        string environmentVariable,
        string executableBaseName,
        string? bundleRelativeSubdirectory = null,
        string? baseDirectoryOverride = null,
        Func<string, string?>? getEnvironmentVariable = null)
    {
        var getEnv = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        var fileName = NormalizeExecutableName(executableBaseName);

        var configured = getEnv(environmentVariable);
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return Path.IsPathFullyQualified(configured) && File.Exists(configured)
                ? Path.GetFullPath(configured)
                : null;
        }

        var baseDir = Path.GetFullPath(baseDirectoryOverride ?? AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        var adjacent = Path.Combine(baseDir, fileName);
        if (File.Exists(adjacent))
        {
            return adjacent;
        }

        var bundled = TryFindInRecognizedBundle(baseDir, bundleRelativeSubdirectory, fileName);
        if (bundled is not null)
        {
            return bundled;
        }

        var devRoot = getEnv(DevWorkspaceRootVariable);
        if (TryValidateDevWorkspaceRoot(devRoot, out var fullDevRoot))
        {
            var devCandidate = Path.Combine(fullDevRoot, "target", "debug", fileName);
            if (File.Exists(devCandidate))
            {
                return devCandidate;
            }
        }

        return null;
    }

    public static string RequireExecutable(
        string environmentVariable,
        string executableBaseName,
        string? bundleRelativeSubdirectory = null,
        string? baseDirectoryOverride = null,
        Func<string, string?>? getEnvironmentVariable = null)
    {
        return FindExecutable(environmentVariable, executableBaseName, bundleRelativeSubdirectory, baseDirectoryOverride, getEnvironmentVariable)
            ?? throw new FileNotFoundException(
                $"{NormalizeExecutableName(executableBaseName)} was not found. Set {environmentVariable} (or {DevWorkspaceRootVariable} in development) or place the executable in {AppContext.BaseDirectory}.");
    }

    public static string? FindDevBuildArtifact(
        string environmentVariable,
        string relativeArtifactPath,
        string? baseDirectoryOverride = null,
        Func<string, string?>? getEnvironmentVariable = null)
    {
        var getEnv = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;

        var configured = getEnv(environmentVariable);
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return Path.IsPathFullyQualified(configured) && File.Exists(configured)
                ? Path.GetFullPath(configured)
                : null;
        }

        var baseDir = Path.GetFullPath(baseDirectoryOverride ?? AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        var adjacent = Path.Combine(baseDir, Path.GetFileName(relativeArtifactPath));
        if (File.Exists(adjacent))
        {
            return adjacent;
        }

        var devRoot = getEnv(DevWorkspaceRootVariable);
        if (TryValidateDevWorkspaceRoot(devRoot, out var fullDevRoot))
        {
            var devCandidate = Path.GetFullPath(Path.Combine(fullDevRoot, relativeArtifactPath));
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (devCandidate.StartsWith(fullDevRoot + Path.DirectorySeparatorChar, comparison) && File.Exists(devCandidate))
            {
                return devCandidate;
            }
        }

        return null;
    }

    private static string? TryFindInRecognizedBundle(string baseDir, string? bundleRelativeSubdirectory, string fileName)
    {
        if (string.IsNullOrWhiteSpace(bundleRelativeSubdirectory)
            || bundleRelativeSubdirectory.Contains("..", StringComparison.Ordinal)
            || bundleRelativeSubdirectory.Contains(Path.DirectorySeparatorChar)
            || bundleRelativeSubdirectory.Contains(Path.AltDirectorySeparatorChar))
        {
            return null;
        }

        var baseInfo = new DirectoryInfo(baseDir);
        var componentsDir = baseInfo.Parent;
        if (componentsDir is null || !string.Equals(componentsDir.Name, "components", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var bundleRoot = componentsDir.Parent?.FullName;
        if (string.IsNullOrEmpty(bundleRoot))
        {
            return null;
        }

        var layoutManifest = Path.Combine(bundleRoot, "manifests", "PACKAGE-LAYOUT.json");
        if (!File.Exists(layoutManifest))
        {
            return null;
        }

        try
        {
            var manifestContent = File.ReadAllText(layoutManifest);
            if (!manifestContent.Contains(ReferenceLayoutMarker, StringComparison.Ordinal))
            {
                return null;
            }
        }
        catch (IOException)
        {
            return null;
        }

        var componentsPrefix = Path.GetFullPath(componentsDir.FullName).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var candidate = Path.GetFullPath(Path.Combine(bundleRoot, "components", bundleRelativeSubdirectory, fileName));
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return candidate.StartsWith(componentsPrefix, comparison) && File.Exists(candidate)
            ? candidate
            : null;
    }

    private static bool TryValidateDevWorkspaceRoot(string? devRoot, out string fullDevRoot)
    {
        fullDevRoot = string.Empty;
        if (string.IsNullOrWhiteSpace(devRoot) || !Path.IsPathFullyQualified(devRoot))
        {
            return false;
        }

        var candidate = Path.GetFullPath(devRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var gitMarker = Path.Combine(candidate, ".git");
        var cargoManifest = Path.Combine(candidate, "Cargo.toml");
        if (!Directory.Exists(candidate)
            || (!Directory.Exists(gitMarker) && !File.Exists(gitMarker))
            || !File.Exists(cargoManifest))
        {
            return false;
        }

        fullDevRoot = candidate;
        return true;
    }

    private static string NormalizeExecutableName(string executableBaseName)
    {
        if (OperatingSystem.IsWindows())
        {
            return executableBaseName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? executableBaseName
                : executableBaseName + ".exe";
        }

        return executableBaseName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? executableBaseName[..^4]
            : executableBaseName;
    }
}
