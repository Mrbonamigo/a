using System.Text.Json;
using Aipc.AuthorityCanvas;

if (args.Length != 1 || args[0] != "run-json")
{
    Console.Error.WriteLine("usage: Aipc.ScenarioCli run-json < request.json");
    return 64;
}
var input = await Console.In.ReadToEndAsync();
var request = JsonSerializer.Deserialize<ScenarioCliRequest>(input, CanvasJson.Options);
if (request is null)
{
    Console.Error.WriteLine("AIPC-SCENARIO-E1722: request is missing or invalid.");
    return 65;
}
var result = new DeterministicScenarioEngine().Run(request.Graph, request.Scenario);
Console.WriteLine(JsonSerializer.Serialize(result, CanvasJson.Options));
return 0;
