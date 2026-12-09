using System.Text.Json;
using Aipc.Operations;
if (args.Length != 3 || args[0] != "run") { Console.Error.WriteLine("usage: aipc-operations run <casebook.json> <journey-id>"); return 64; }
var journey = CasebookLoader.Load(args[1]).SingleOrDefault(item => item.Id == args[2]);
if (journey is null) { Console.Error.WriteLine("journey not found"); return 66; }
var health = Environment.GetEnvironmentVariable("AIPC_E19_NODE_HEALTH") ?? "ready";
Console.WriteLine(JsonSerializer.Serialize(new OperationalJourneyEngine().Run(journey, health), OperationsJson.Options)); return 0;
