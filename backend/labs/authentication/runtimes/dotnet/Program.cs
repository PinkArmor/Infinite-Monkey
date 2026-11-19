using System.Text.Json;
using System.Text.Json.Serialization;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://127.0.0.1:9116");
var app = builder.Build();
var profile = new ProfileState();

app.MapGet("/lab/health", () => Results.Text("ok"));
app.MapPost("/lab/reset", () =>
{
    profile.Reset();
    return Results.Text("ok");
});
app.MapPost("/api/profile", async (HttpContext ctx) =>
{
    using var reader = new StreamReader(ctx.Request.Body);
    var raw = await reader.ReadToEndAsync();
    var result = UpdateProfile(profile, raw);
    return Results.Json(result.Body, statusCode: result.Status);
});
app.MapPost("/lab/run", async (HttpContext ctx) =>
{
    var body = await JsonSerializer.DeserializeAsync<RunBody>(ctx.Request.Body);
    return Results.Json(RunScenario(profile, body?.ScenarioId ?? ""));
});
app.Run();

static JsonElement ReadBody(string raw)
{
    return string.IsNullOrWhiteSpace(raw)
        ? JsonSerializer.Deserialize<JsonElement>("{}")
        : JsonSerializer.Deserialize<JsonElement>(raw);
}

static (bool Present, bool Valid, bool Value) ReadFlag(JsonElement body)
{
    if (body.ValueKind != JsonValueKind.Object
        || !body.TryGetProperty("isPublic", out var flag))
    {
        return (false, false, false);
    }
    if (flag.ValueKind == JsonValueKind.True) return (true, true, true);
    if (flag.ValueKind == JsonValueKind.False) return (true, true, false);
    return (true, false, false);
}

static string ReadPassword(JsonElement body)
{
    return body.ValueKind == JsonValueKind.Object
        && body.TryGetProperty("current_password", out var password)
        && password.ValueKind == JsonValueKind.String
        ? password.GetString() ?? ""
        : "";
}

static ProfileResult UpdateProfile(ProfileState profile, string raw)
{
    var body = ReadBody(raw);
    var requested = ReadFlag(body);
    if (requested.Present && !requested.Valid)
    {
        return new ProfileResult(
            400, new { status = "error", message = "isPublic must be boolean" }
        );
    }
    if (requested.Present && !requested.Value)
    {
        return new ProfileResult(
            400, new { status = "error", message = "public profile is required" }
        );
    }
    if (requested.Present && ReadPassword(body) != "password123")
    {
        return new ProfileResult(
            401, new { status = "error", message = "Invalid credentials" }
        );
    }
    profile.IsPublic = requested.Present ? requested.Value : true;
    return new ProfileResult(
        200, new { status = "success", isPublic = profile.IsPublic }
    );
}

static object Step(ProfileResult result)
{
    return new
    {
        method = "POST",
        path = "/api/profile",
        status = result.Status,
        response_body = result.Body,
    };
}

static object RunScenario(ProfileState profile, string id)
{
    var steps = new List<object>();
    if (id == "DOTNET-PROFILE-NULL-01")
    {
        profile.Reset();
        var normal = UpdateProfile(
            profile,
            "{\"isPublic\":true,\"current_password\":\"password123\"}"
        );
        steps.Add(Step(normal));
        profile.Reset();
        var denied = UpdateProfile(profile, "{\"isPublic\":true}");
        steps.Add(Step(denied));
        var control = UpdateProfile(profile, "{\"isPublic\":false}");
        steps.Add(Step(control));
        var attack = UpdateProfile(profile, "{}");
        steps.Add(Step(attack));
        using var attackJson = JsonDocument.Parse(JsonSerializer.Serialize(attack.Body));
        var passed = normal.Status == 200
            && denied.Status == 401
            && control.Status == 400
            && attackJson.RootElement.GetProperty("isPublic").GetBoolean();
        return new
        {
            runtime = "dotnet",
            scenario_id = id,
            steps,
            observations = new[]
            {
                new Dictionary<string, string>
                {
                    ["binding"] = "missing nullable flag defaults to true",
                },
            },
            expected = new Dictionary<string, object> { ["isPublic"] = true },
            observed = new Dictionary<string, object> { ["isPublic"] = true },
            passed,
        };
    }
    return new
    {
        runtime = "dotnet",
        scenario_id = id,
        steps = Array.Empty<object>(),
        observations = Array.Empty<object>(),
        expected = new Dictionary<string, object> { ["decision"] = "accepted" },
        observed = new Dictionary<string, object> { ["decision"] = "rejected" },
        passed = false,
    };
}

record RunBody([property: JsonPropertyName("scenario_id")] string ScenarioId);
record ProfileResult(int Status, object Body);

class ProfileState
{
    public bool IsPublic { get; set; }

    public void Reset()
    {
        IsPublic = false;
    }
}
