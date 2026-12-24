---
title: "Building an MCP JSON Relay in C# from Scratch"
date: 2026-12-24 12:00:00 -500
categories: [Development, MCP]
tags: [CSharp, dotnet, MCP]
mermaid: true
---

In this tutorial we build three small .NET programs from an empty folder and wire them together:

1. an **HTTP server** that knows nothing about MCP,
2. an **MCP server** that exposes one tool and forwards whatever it receives to that HTTP server, and
3. an **MCP client** that connects by IP address and port and sends a JSON document through the chain.

By the end you will have typed every line of a working project, watched real MCP messages go over the wire, and written 58 tests that prove it works.

```text
McpClient  ──[ MCP over HTTP · :5050 ]──▶  McpServer  ──[ POST /json · :6060 ]──▶  HttpServer
```

# Project layout

```c
McpDemoHttp/
├── McpDemoHttp.sln
├── McpClient/
│   ├── McpClient.csproj            # ModelContextProtocol 2.4.0
│   ├── McpCommunicationModule.cs   # connect, list tools, call tools, SendJsonAsync
│   └── Program.cs                  # [ip] [port] [json]
├── McpServer/
│   ├── McpServer.csproj            # ModelContextProtocol.AspNetCore 2.4.0
│   ├── ForwardingTools.cs          # the send_json tool
│   └── Program.cs                  # [ip] [port] [http-server-url] | --stdio
├── HttpServer/
│   ├── HttpServer.csproj           # no MCP packages at all
│   ├── JsonEndpoints.cs            # POST /json
│   └── Program.cs                  # [ip] [port]
└── McpDemoHttp.Tests/              # 58 xUnit tests
```

## What you will learn

- What the Model Context Protocol actually sends, and how it differs from the transport that carries it.
- How to host an MCP server inside ASP.NET Core with the official C# SDK.
- How to turn an MCP tool call into a call to an existing HTTP API.
- How to write an MCP client that connects to a server by IP address and port.
- How to test each piece on its own and the whole chain together.

## Before you start

You need the **.NET 10 SDK**. Check what you have:

```bash
dotnet --version
```

Anything starting with `10.` is fine. If you only have .NET 6 or 7, install .NET 10: the MCP server package used here needs .NET 8 or later.

> If you install with Microsoft's `dotnet-install.sh` script instead of a package manager, the SDK lands in `~/.dotnet`. Add `export DOTNET_ROOT=$HOME/.dotnet` and `export PATH=$HOME/.dotnet:$PATH` to your shell profile so it is found before any older system copy.
{: .prompt-tip }

You also need `curl` for poking at the servers, and two or three terminal windows.

## The big picture

```mermaid
flowchart LR
    subgraph C["McpClient (console app)"]
        C1["McpCommunicationModule<br/>.SendJsonAsync(json)"]
    end
    subgraph M["McpServer · 127.0.0.1:5050"]
        M1["tool: send_json<br/>ForwardingTools.cs"]
    end
    subgraph H["HttpServer · 127.0.0.1:6060"]
        H1["POST /json<br/>JsonEndpoints.cs"]
    end
    C1 -- "MCP: tools/call<br/>(JSON-RPC over Streamable HTTP)" --> M1
    M1 -- "plain HTTP: POST /json<br/>(no MCP)" --> H1
    H1 -. "200 OK" .-> M1
    M1 -. "tool result" .-> C1
```

Why would anyone put an MCP server in the middle? Plenty of systems already expose their functionality as HTTP endpoints. MCP gives AI applications and other clients a standard way to *discover* and *call* tools, but it doesn't replace the services behind those tools. So a very common pattern is an MCP server that acts as an adapter: it publishes tools in MCP terms and, behind each tool, calls an existing HTTP API. We are building that pattern at its smallest useful size: one tool, one endpoint, and one payload type (any JSON).

### A two-minute MCP primer

MCP defines a set of **messages**, written as JSON-RPC 2.0: an `initialize` handshake, then requests such as `tools/list` ("what can you do?") and `tools/call` ("do this"). Those messages need something to travel over, and the spec defines two standard **transports**:

| Transport | How messages travel |
|---|---|
| **Streamable HTTP** | Each JSON-RPC message is the body of an HTTP `POST`. The reply comes back as JSON or as a server-sent event stream. |
| **stdio** | The client starts the server as a child process and they exchange JSON over stdin and stdout. |

We will use Streamable HTTP, because we want to connect by IP address and port. Keep the distinction in mind, because both hops in our project use HTTP but carry different things: the first hop carries **MCP messages inside HTTP**, and the second hop is a **plain REST call** whose body is just your JSON.

### Why build it back to front

We build the HTTP server first, then the MCP server, then the client. Each piece only depends on the one after it in the chain, so after every step you can run what you have and check it with `curl` before moving on.

## Step 0: Create the solution

Make a folder and an empty solution to hold the projects:

```bash
mkdir McpDemoHttp
cd McpDemoHttp
dotnet new sln -n McpDemoHttp
```

A solution is just a list of projects, so that `dotnet build` and `dotnet test` at the top level act on all of them at once. Every command from here on runs from this `McpDemoHttp` folder.

## Step 1: The HTTP server

This is the "existing API" that our MCP server will sit in front of. It has a single endpoint, `POST /json`, which accepts any JSON document, logs it, and echoes it back.

### Create the project

```bash
dotnet new web -n HttpServer -o HttpServer
dotnet sln add HttpServer
rm -r HttpServer/Properties
```

`dotnet new web` creates an empty ASP.NET Core app. We delete its `Properties` folder because it contains `launchSettings.json`, which would pick a random port for `dotnet run`. We want to choose the address and port ourselves from the command line.

### Add the endpoint

Create a new file for the route. Keeping it out of `Program.cs` will let the test project host exactly the same endpoint later.

```csharp
using System.Text.Json;

/// <summary>The HTTP server's routes. Kept separate from Program.cs so tests can host them too.</summary>
public static class JsonEndpoints
{
    public static IEndpointRouteBuilder MapJsonEndpoints(this IEndpointRouteBuilder app)
    {
        // Accepts any JSON document in the request body (Content-Type: application/json).
        app.MapPost("/json", (JsonElement content, ILoggerFactory loggerFactory) =>
        {
            loggerFactory.CreateLogger("HttpServer")
                .LogInformation("POST /json  body = {Json}", content.GetRawText());

            return new { received = content, handledBy = "HttpServer" };
        });

        return app;
    }
}
```
{: file="HttpServer/JsonEndpoints.cs" }

Binding the body to `JsonElement` is the important choice here. A `JsonElement` can hold any JSON value (an object, an array, a string, a number), so the endpoint doesn't need to know the shape of the data. ASP.NET Core rejects a body that isn't valid JSON with `400 Bad Request` before our code even runs.

### Write `Program.cs`

Replace the template's `Program.cs` completely:

```csharp
using System.Net;

// A plain HTTP server (no MCP). The MCP server forwards every tool call here.
// Usage: HttpServer [ip-address] [port]   (default 127.0.0.1:6060)
var address = IPAddress.Loopback;
var port = 6060;
if ((args.Length > 0 && !IPAddress.TryParse(args[0], out address!)) ||
    (args.Length > 1 && !int.TryParse(args[1], out port)))
{
    Console.Error.WriteLine("Usage: HttpServer [ip-address] [port]");
    return 1;
}

var builder = WebApplication.CreateBuilder();
builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(address, port));

var app = builder.Build();

app.MapJsonEndpoints(); // the routes are in JsonEndpoints.cs

await app.RunAsync();
return 0;
```
{: file="HttpServer/Program.cs" }

`ConfigureKestrel(... Listen(address, port))` tells ASP.NET Core's built-in web server, Kestrel, exactly where to listen. The default, `127.0.0.1`, means only programs on this machine can connect, which is what we want while experimenting.

### Checkpoint: try it

Start the server in your first terminal:

```bash
dotnet run --project HttpServer
```

In a second terminal, send it some JSON:

```bash
curl -s http://127.0.0.1:6060/json \
  -H 'Content-Type: application/json' \
  -d '{"user":"bob","action":"login"}'
```

You should get your JSON back, wrapped:

```json
{"received":{"user":"bob","action":"login"},"handledBy":"HttpServer"}
```

And the server's terminal logs what arrived:

```text
info: HttpServer[0]
      POST /json  body = {"user":"bob","action":"login"}
```

Leave this server running for the next step.

## Step 2: The MCP server

Now the interesting part. The MCP server publishes one tool, `send_json`. When a client calls it, the tool posts the client's JSON to the HTTP server and returns whatever comes back.

### Create the project and add the SDK

```bash
dotnet new web -n McpServer -o McpServer
dotnet sln add McpServer
rm -r McpServer/Properties
dotnet add McpServer package ModelContextProtocol.AspNetCore --version 2.4.0
```

`ModelContextProtocol.AspNetCore` is the official C# MCP SDK plus the pieces that host an MCP server inside ASP.NET Core over Streamable HTTP. It pulls in the core `ModelContextProtocol` package automatically.

### Write the tool

In the C# SDK, a tool is a plain static method with two attributes. Create this file:

```csharp
using System.ComponentModel;
using System.Text;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Server;

/// <summary>
/// MCP tools that do no work themselves: each one passes the client's input to the
/// HTTP server and returns that server's response body to the client.
/// </summary>
[McpServerToolType]
public static class ForwardingTools
{
    /// <summary>Name of the HttpClient that is configured with the HTTP server's address.</summary>
    public const string HttpServerClient = "HttpServer";

    [McpServerTool(Name = "send_json"), Description("Forwards a JSON document to the HTTP server and returns the server's JSON response.")]
    public static Task<string> SendJson(
        IHttpClientFactory httpClientFactory,
        [Description("The JSON content to forward. Any valid JSON value.")] JsonElement content,
        CancellationToken cancellationToken)
        => Forward(
            httpClientFactory,
            // The client's JSON is passed on unchanged as the HTTP request body.
            http => http.PostAsync("json", new StringContent(content.GetRawText(), Encoding.UTF8, "application/json"), cancellationToken),
            cancellationToken);

    private static async Task<string> Forward(
        IHttpClientFactory httpClientFactory,
        Func<HttpClient, Task<HttpResponseMessage>> send,
        CancellationToken cancellationToken)
    {
        var http = httpClientFactory.CreateClient(HttpServerClient);
        try
        {
            using var response = await send(http);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);

            if (!response.IsSuccessStatusCode)
                throw new McpException($"HTTP server returned {(int)response.StatusCode} {response.ReasonPhrase}: {body}");

            return body;
        }
        catch (HttpRequestException ex)
        {
            // McpException messages are passed back to the MCP client as the tool error.
            throw new McpException($"Could not reach the HTTP server at {http.BaseAddress}: {ex.Message}");
        }
    }
}
```
{: file="McpServer/ForwardingTools.cs" }

There's a lot packed in here, so let's take it apart.

**The attributes.** `[McpServerToolType]` marks the class so the SDK will find it. `[McpServerTool(Name = "send_json")]` turns the method into a tool, and the `[Description]` attributes become the text clients see when they ask what tools exist. Write these descriptions for a reader who has never seen your code, because that is exactly who reads them, and that includes AI models deciding which tool to call.

**Where the parameters come from.** The SDK fills each parameter from one of three places:

| Parameter | Filled from |
|---|---|
| `JsonElement content` | The tool call's arguments. This is the only parameter that appears in the tool's input schema. |
| `IHttpClientFactory httpClientFactory` | ASP.NET Core's dependency injection container. |
| `CancellationToken cancellationToken` | The request. It fires if the client cancels or disconnects. |

**Forwarding unchanged.** `content.GetRawText()` returns the exact JSON text the client sent. The HTTP server therefore receives the same document byte for byte, rather than a re-serialized copy with different spacing or escaping.

**Turning HTTP failures into MCP failures.** The `Forward` helper returns the response body on success. If the HTTP server returns an error status, or can't be reached at all, it throws an `McpException`. The SDK catches that and sends its message back to the client as a *tool error*, which is much more useful to the caller than a dropped connection.

### Write `Program.cs`

Replace the template's `Program.cs`:

```csharp
using System.Net;

// The MCP server forwards every tool call to the HTTP server: McpClient -> McpServer -> HttpServer.
// Usage:
//   McpServer [ip-address] [port] [http-server-url]   serve MCP over plain HTTP (default 127.0.0.1:5050)
//   McpServer --stdio [http-server-url]               serve a single client over stdin/stdout
// http-server-url is where tool calls are forwarded (default http://127.0.0.1:6060).
const string DefaultHttpServerUrl = "http://127.0.0.1:6060";

if (args.Contains("--stdio"))
{
    var stdioBuilder = Host.CreateApplicationBuilder();

    // stdout carries the MCP JSON-RPC stream, so all logging must go to stderr.
    stdioBuilder.Logging.AddConsole(options => options.LogToStandardErrorThreshold = LogLevel.Trace);
    stdioBuilder.Services.AddMcpServer().WithStdioServerTransport().WithToolsFromAssembly();

    if (!TryAddHttpServerClient(stdioBuilder.Services, args.FirstOrDefault(a => a != "--stdio")))
        return 1;

    await stdioBuilder.Build().RunAsync();
    return 0;
}

var address = IPAddress.Loopback;
var port = 5050;
if ((args.Length > 0 && !IPAddress.TryParse(args[0], out address!)) ||
    (args.Length > 1 && !int.TryParse(args[1], out port)))
{
    Console.Error.WriteLine("Usage: McpServer [ip-address] [port] [http-server-url] | McpServer --stdio [http-server-url]");
    return 1;
}

var builder = WebApplication.CreateBuilder();

// Plain HTTP: traffic is NOT encrypted.
builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(address, port));

builder.Services
    .AddMcpServer()
    .WithHttpTransport()
    .WithToolsFromAssembly(); // the tools are in ForwardingTools.cs

if (!TryAddHttpServerClient(builder.Services, args.Length > 2 ? args[2] : null))
    return 1;

var app = builder.Build();
app.MapMcp(); // MCP endpoint at http://<address>:<port>/

await app.RunAsync();
return 0;

// Registers the HttpClient the tools use to reach the HTTP server.
static bool TryAddHttpServerClient(IServiceCollection services, string? url)
{
    url ??= DefaultHttpServerUrl;
    if (!Uri.TryCreate(url.TrimEnd('/') + "/", UriKind.Absolute, out var baseAddress) ||
        (baseAddress.Scheme != Uri.UriSchemeHttp && baseAddress.Scheme != Uri.UriSchemeHttps))
    {
        Console.Error.WriteLine($"'{url}' is not a valid HTTP server URL.");
        return false;
    }

    services.AddHttpClient(ForwardingTools.HttpServerClient, http => http.BaseAddress = baseAddress);
    return true;
}
```
{: file="McpServer/Program.cs" }

The MCP part is just four calls:

- `AddMcpServer()` registers the MCP server.
- `WithHttpTransport()` chooses Streamable HTTP as the transport.
- `WithToolsFromAssembly()` scans our compiled code for `[McpServerToolType]` classes and registers their tools.
- `app.MapMcp()` attaches the MCP endpoint to the web app, at the root path `/`.

`TryAddHttpServerClient` registers a *named* `HttpClient` whose base address is the HTTP server. The tool asks for it by name through `IHttpClientFactory`. Letting the factory manage `HttpClient` instances gives us connection pooling for free, and later it lets the tests swap in a fake.

The `--stdio` branch is a bonus. It runs the same tool over stdin and stdout instead of HTTP, which is how desktop AI apps usually launch local MCP servers. Note the logging line: in stdio mode stdout *is* the protocol channel, so a single stray log line there would corrupt it. All logging goes to stderr instead.

### Checkpoint: talk MCP with curl

Make sure the HTTP server from Step 1 is still running. Start the MCP server in another terminal:

```bash
dotnet run --project McpServer
```

Now speak MCP to it by hand. First the handshake:

```bash
curl -s http://127.0.0.1:5050/ \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
```

```text
event: message
data: {"result":{"protocolVersion":"2025-06-18","capabilities":{"logging":{},"tools":{}},"serverInfo":{"name":"McpServer","version":"1.0.0.0"}},"id":1,"jsonrpc":"2.0"}
```

The reply comes back as a **server-sent event** (`event:` and `data:` lines). Streamable HTTP allows that so a server can stream several messages for one request; here there is just one.

> The `Accept` header must list **both** `application/json` and `text/event-stream`. Leave either out and the server answers `400 Bad Request` with an empty body, which is easy to mistake for a wrong URL.
{: .prompt-warning }

Next, ask what tools exist:

```bash
curl -s http://127.0.0.1:5050/ \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

```text
data: {"result":{"tools":[{"name":"send_json","description":"Forwards a JSON document to the HTTP server and returns the server's JSON response.","inputSchema":{"type":"object","properties":{"content":{"description":"The JSON content to forward. Any valid JSON value."}},"required":["content"]}}]},"id":2,"jsonrpc":"2.0"}
```

The SDK generated the `inputSchema` from our method signature. Because `content` is a `JsonElement`, the schema puts no type on it, so any JSON value is allowed.

Finally, call the tool:

```bash
curl -s http://127.0.0.1:5050/ \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_json","arguments":{"content":{"user":"bob","action":"login"}}}}'
```

```text
data: {"result":{"content":[{"type":"text","text":"{\u0022received\u0022:{\u0022user\u0022:\u0022bob\u0022,\u0022action\u0022:\u0022login\u0022},\u0022handledBy\u0022:\u0022HttpServer\u0022}"}]},"id":3,"jsonrpc":"2.0"}
```

Look at the HTTP server's terminal: it logged a `POST /json` with your JSON. The relay works.

Those `\u0022` sequences are escaped quote characters. A tool result is a list of *content blocks*, and our tool returns a `string`, so the HTTP server's JSON travels as text inside JSON. Our client will unwrap it in the next step.

## Step 3: The MCP client

`curl` proved the server works, but nobody wants to hand-write JSON-RPC. The SDK includes a client, and we'll wrap it in one class with a small, friendly API: give it an IP address and a port, connect, and send JSON.

### Create the project and add the SDK

```bash
dotnet new console -n McpClient -o McpClient
dotnet sln add McpClient
dotnet add McpClient package ModelContextProtocol --version 2.4.0
```

The client only needs the core `ModelContextProtocol` package, not the ASP.NET Core one.

### Write the communication module

```csharp
using System.Net;
using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

/// <summary>
/// Handles all communication with an MCP server over plain HTTP (Streamable HTTP, not encrypted).
/// </summary>
public sealed class McpCommunicationModule : IAsyncDisposable
{
    private readonly Uri _endpoint;
    private McpClient? _client;

    /// <param name="ipAddress">IP address the MCP server is accepting connections on.</param>
    /// <param name="port">Port the MCP server is accepting connections on.</param>
    public McpCommunicationModule(string ipAddress, int port)
    {
        if (!IPAddress.TryParse(ipAddress, out var parsed))
            throw new ArgumentException($"'{ipAddress}' is not a valid IP address.", nameof(ipAddress));
        if (port < 1 || port > IPEndPoint.MaxPort)
            throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");

        _endpoint = new UriBuilder(Uri.UriSchemeHttp, parsed.ToString(), port).Uri;
    }

    public bool IsConnected => _client is not null;

    /// <summary>Name and version the server reported during the handshake.</summary>
    public string? ServerName => _client?.ServerInfo?.Name;
    public string? ServerVersion => _client?.ServerInfo?.Version;

    /// <summary>Opens the connection and performs the MCP initialize handshake.</summary>
    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        if (_client is not null)
            throw new InvalidOperationException("Already connected.");

        var httpClient = new HttpClient();

        try
        {
            var transport = new HttpClientTransport(
                new HttpClientTransportOptions
                {
                    Endpoint = _endpoint,
                    TransportMode = HttpTransportMode.StreamableHttp,
                },
                httpClient,
                ownsHttpClient: true);

            _client = await McpClient.CreateAsync(transport, cancellationToken: cancellationToken);
        }
        catch
        {
            httpClient.Dispose();
            throw;
        }
    }

    /// <summary>Returns the tools the server exposes.</summary>
    public async Task<IList<McpClientTool>> ListToolsAsync(CancellationToken cancellationToken = default)
        => await Client.ListToolsAsync(cancellationToken: cancellationToken);

    /// <summary>Calls a tool and returns its text output. Throws if the server reports a tool error.</summary>
    public async Task<string> CallToolAsync(
        string toolName,
        IReadOnlyDictionary<string, object?>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        var result = await Client.CallToolAsync(toolName, arguments, cancellationToken: cancellationToken);
        var text = string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

        if (result.IsError == true)
            throw new InvalidOperationException($"Tool '{toolName}' failed: {text}");

        return text;
    }

    /// <summary>
    /// Sends JSON content to the MCP server, which forwards it to the HTTP server.
    /// Returns the HTTP server's JSON response.
    /// </summary>
    /// <param name="json">The JSON text to send. Must be valid JSON.</param>
    public async Task<string> SendJsonAsync(string json, CancellationToken cancellationToken = default)
    {
        JsonElement content;
        try
        {
            using var document = JsonDocument.Parse(json);
            content = document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new ArgumentException($"Content is not valid JSON: {ex.Message}", nameof(json));
        }

        return await CallToolAsync(
            "send_json",
            new Dictionary<string, object?> { ["content"] = content },
            cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_client is not null)
        {
            await _client.DisposeAsync();
            _client = null;
        }
    }

    private McpClient Client
        => _client ?? throw new InvalidOperationException("Not connected. Call ConnectAsync first.");
}
```
{: file="McpClient/McpCommunicationModule.cs" }

Walking through it top to bottom:

- **Constructor.** It validates the IP address and port immediately, so a typo fails right here with a clear exception rather than as a confusing network error later. It then builds the endpoint URL, `http://<ip>:<port>/`.
- **`ConnectAsync`.** It creates the SDK's `HttpClientTransport` in Streamable HTTP mode and hands it to `McpClient.CreateAsync`, which performs the `initialize` handshake you did by hand with curl. `ownsHttpClient: true` means the transport disposes the `HttpClient` when the client is disposed.
- **`CallToolAsync`.** It sends `tools/call`, joins the text blocks of the result, and turns a result flagged `isError` into an exception. This is where the escaped JSON string from the curl output becomes a normal string again.
- **`SendJsonAsync`.** This is the method you'll actually use. It parses the text first, so invalid JSON is rejected locally and never hits the network. It passes the parsed `JsonElement` as the argument, so the SDK sends it as real JSON instead of a quoted string. `Clone()` is needed because the element must outlive the `JsonDocument` it came from.
- **`IAsyncDisposable`.** Use the module with `await using` and the connection is closed for you.

### Write `Program.cs`

Replace the template's `Program.cs` with a small command-line front end:

```csharp
// Usage: dotnet run --project McpClient -- [ip-address] [port] [json-content]
var ipAddress = args.Length > 0 ? args[0] : "127.0.0.1";
var port = 5050;
if (args.Length > 1 && !int.TryParse(args[1], out port))
{
    Console.Error.WriteLine($"'{args[1]}' is not a valid port number.");
    return 1;
}

McpCommunicationModule mcp;
try
{
    mcp = new McpCommunicationModule(ipAddress, port);
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

await using var _ = mcp;

try
{
    await mcp.ConnectAsync();
}
catch (HttpRequestException ex)
{
    var reason = ex.InnerException?.Message ?? ex.Message;
    Console.Error.WriteLine($"Could not connect to MCP server at {ipAddress}:{port}: {reason}");
    return 1;
}

Console.WriteLine($"Connected to: {mcp.ServerName} {mcp.ServerVersion} at {ipAddress}:{port}");

Console.WriteLine("\nTools:");
foreach (var tool in await mcp.ListToolsAsync())
{
    Console.WriteLine($"  {tool.Name} - {tool.Description}");
}

// The JSON content to send: the third argument, or a sample document.
var json = args.Length > 2
    ? args[2]
    : """{"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]}""";

Console.WriteLine($"\nSending JSON:\n  {json}");

try
{
    var response = await mcp.SendJsonAsync(json);
    Console.WriteLine($"\nResponse from HTTP server:\n  {response}");
    return 0;
}
catch (ArgumentException ex) // the content is not valid JSON
{
    Console.Error.WriteLine($"\n{ex.Message}");
    return 1;
}
catch (InvalidOperationException ex) // the server reported a tool error
{
    Console.Error.WriteLine($"\nERROR: {ex.Message}");
    return 1;
}
```
{: file="McpClient/Program.cs" }

Each kind of failure gets its own `catch` and a message that says what went wrong: a bad address, an MCP server that isn't running, invalid JSON, or a tool error such as the HTTP server being down.

### Checkpoint: the full chain

With both servers still running, use your third terminal:

```bash
dotnet run --project McpClient
```

```text
Connected to: McpServer 1.0.0.0 at 127.0.0.1:5050

Tools:
  send_json - Forwards a JSON document to the HTTP server and returns the server's JSON response.

Sending JSON:
  {"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]}

Response from HTTP server:
  {"received":{"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]},"handledBy":"HttpServer"}
```

Now send your own document as the third argument:

```bash
dotnet run --project McpClient -- 127.0.0.1 5050 '{"order":{"id":17,"items":[{"sku":"A1","qty":2}],"paid":true}}'
```

Notice that the response is plain JSON again, with no `\u0022` in sight: `CallToolAsync` unwrapped the text block for you.

Using the module from your own code takes four lines:

```csharp
await using var mcp = new McpCommunicationModule("127.0.0.1", 5050);
await mcp.ConnectAsync();

var reply = await mcp.SendJsonAsync("""{"user":"bob","action":"login"}""");
```

## What just happened on the wire

Here is the full conversation your client just had, step by step:

```mermaid
sequenceDiagram
    participant C as McpClient
    participant M as McpServer :5050
    participant H as HttpServer :6060

    Note over C,M: handshake
    C->>M: initialize
    M-->>C: serverInfo: McpServer 1.0.0.0
    C->>M: notifications/initialized

    Note over C,M: discovery
    C->>M: tools/list
    M-->>C: tools: [ send_json ]

    Note over C,H: tool call
    C->>M: tools/call send_json (arguments.content = your JSON)
    M->>H: POST /json (application/json)
    Note right of H: log + echo
    H-->>M: 200 {"received": ..., "handledBy": "HttpServer"}
    M-->>C: result.content[0].text = the backend's body, as a string
```

Only the `tools/call` step ever reaches the HTTP server. The handshake and discovery stay between the client and the MCP server.

It also helps to see how your JSON is wrapped on each hop:

```mermaid
flowchart TB
    subgraph R1["Request, hop 1: client → MCP server"]
        direction TB
        A1["HTTP POST /  ·  application/json"] --> A2["JSON-RPC  method: tools/call"]
        A2 --> A3["params.arguments.content"]
        A3 --> A4["{&quot;user&quot;:&quot;bob&quot;,&quot;action&quot;:&quot;login&quot;}"]
    end
    subgraph R2["Request, hop 2: MCP server → HTTP server"]
        direction TB
        B1["HTTP POST /json  ·  application/json"] --> B2["{&quot;user&quot;:&quot;bob&quot;,&quot;action&quot;:&quot;login&quot;}<br/>(the whole body, sent as received)"]
    end
    subgraph R3["Response, hop 1: MCP server → client"]
        direction TB
        D1["SSE event: message"] --> D2["JSON-RPC result"]
        D2 --> D3["content[0]  type: text"]
        D3 --> D4["a JSON string holding the backend's JSON"]
    end
```

On the MCP hop your JSON sits three envelopes deep. On the backend hop the envelopes are gone and your JSON is the entire request body. That's the whole job of the MCP server in one picture.

## Break it on purpose

A good way to understand a system is to watch it fail. Try each of these:

**Stop the HTTP server** (Ctrl+C in its terminal) and run the client again:

```text
ERROR: Tool 'send_json' failed: An error occurred invoking 'send_json': Could not reach the HTTP server at http://127.0.0.1:6060/: Connection refused (127.0.0.1:6060)
```

The MCP connection still works; only the tool failed. That's our `McpException` travelling back as a tool error. On the wire the call *succeeds*, and the result carries `"isError": true`:

```mermaid
sequenceDiagram
    participant C as McpClient
    participant M as McpServer
    participant H as HttpServer (not listening)

    C->>M: tools/call send_json
    M-xH: POST /json
    Note over M: HttpRequestException → McpException
    M-->>C: result { isError: true }
    Note over C: CallToolAsync throws InvalidOperationException
```

This is a deliberate part of MCP's design. A JSON-RPC error means "your request was malformed"; a tool error means "the tool ran and failed", and the message is meant to be read by whoever made the call.

**Send invalid JSON:**

```bash
dotnet run --project McpClient -- 127.0.0.1 5050 '{not json'
```

```text
Content is not valid JSON: 'n' is an invalid start of a property name. Expected a '"'. LineNumber: 0 | BytePositionInLine: 1. (Parameter 'json')
```

Nothing was sent: the client caught it before touching the network.

**Stop the MCP server** and run the client:

```text
Could not connect to MCP server at 127.0.0.1:5050: Connection refused
```

Here's the full picture:

| Failure | Caught by | What you see |
|---|---|---|
| Bad IP address or port | Module constructor | `ArgumentException` / `ArgumentOutOfRangeException`, nothing sent |
| Invalid JSON text | `SendJsonAsync` | `ArgumentException` with the parser's position, nothing sent |
| MCP server not running | `ConnectAsync` | `HttpRequestException`: Connection refused |
| HTTP server not running | `Forward` on the MCP server | Tool error naming the HTTP server's address |
| HTTP server returns 4xx or 5xx | `Forward` on the MCP server | Tool error with the status code and response body |
| Unknown tool name | MCP SDK on the server | JSON-RPC error, thrown by `CallToolAsync` |

## Step 4: Tests

Manual checks are great while building, but tests keep the project working as it changes. We'll write four groups:

| Test file | What it tests | How |
|---|---|---|
| `McpCommunicationModuleTests` | Argument checks, calls before connecting, invalid JSON | No server at all |
| `ForwardingToolsTests` | The `send_json` tool in isolation | HTTP server replaced by a fake |
| `HttpServerTests` | The `POST /json` endpoint | Real HTTP requests on loopback |
| `PipelineTests` | The whole chain | Both servers started inside the test |

### Create the test project

```bash
dotnet new xunit -n McpDemoHttp.Tests -o McpDemoHttp.Tests
dotnet sln add McpDemoHttp.Tests
rm McpDemoHttp.Tests/UnitTest1.cs
dotnet add McpDemoHttp.Tests reference McpClient McpServer HttpServer
```

The tests start real web servers, so the test project needs ASP.NET Core too. Open `McpDemoHttp.Tests/McpDemoHttp.Tests.csproj` and add this block inside `<Project>`:

```xml
  <ItemGroup>
    <!-- Needed to host the HTTP server and MCP server inside the test process. -->
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
  </ItemGroup>
```
{: file="McpDemoHttp.Tests/McpDemoHttp.Tests.csproj" }

### A helper to start servers

The tests need to start the servers the same way their `Program.cs` files do, but on a free port so they never clash with a copy you have running. Listening on port `0` asks the operating system to pick any free port.

```csharp
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace McpDemoHttp.Tests;

/// <summary>
/// Starts the HTTP server and the MCP server inside the test process, each on a free loopback port,
/// wired up the same way as their Program.cs files.
/// </summary>
internal static class TestHosts
{
    public static async Task<WebApplication> StartHttpServerAsync()
    {
        var builder = CreateBuilder();

        var app = builder.Build();
        app.MapJsonEndpoints();

        await app.StartAsync();
        return app;
    }

    public static async Task<WebApplication> StartMcpServerAsync(Uri httpServerUrl)
    {
        var builder = CreateBuilder();

        builder.Services
            .AddMcpServer()
            .WithHttpTransport()
            .WithToolsFromAssembly(typeof(ForwardingTools).Assembly);

        builder.Services.AddHttpClient(ForwardingTools.HttpServerClient, http => http.BaseAddress = httpServerUrl);

        var app = builder.Build();
        app.MapMcp();

        await app.StartAsync();
        return app;
    }

    /// <summary>The port a started server is actually listening on.</summary>
    public static int PortOf(WebApplication app) => new Uri(app.Urls.First()).Port;

    /// <summary>A loopback port that nothing is listening on.</summary>
    public static int GetUnusedPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static WebApplicationBuilder CreateBuilder()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0)); // 0 = any free port
        return builder;
    }
}
```
{: file="McpDemoHttp.Tests/TestHosts.cs" }

Note `WithToolsFromAssembly(typeof(ForwardingTools).Assembly)`. In the real server the tools live in the running program's own assembly, but here the running assembly is the test project, so we point the scan at the MCP server's assembly explicitly.

### Testing the client module without a server

The cheapest tests need no server at all. They check that bad input is rejected early and that calling methods in the wrong order fails clearly.

```csharp
namespace McpDemoHttp.Tests;

/// <summary>Tests for McpCommunicationModule that need no running server.</summary>
public class McpCommunicationModuleTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("192.168.1.20")]
    [InlineData("::1")]
    public async Task Constructor_AcceptsValidIpAddress(string ipAddress)
    {
        await using var mcp = new McpCommunicationModule(ipAddress, 5050);

        Assert.False(mcp.IsConnected);
        Assert.Null(mcp.ServerName);
        Assert.Null(mcp.ServerVersion);
    }

    [Theory]
    [InlineData("")]
    [InlineData("notanip")]
    [InlineData("localhost")]
    [InlineData("999.1.1.1")]
    public void Constructor_RejectsInvalidIpAddress(string ipAddress)
    {
        var ex = Assert.Throws<ArgumentException>(() => new McpCommunicationModule(ipAddress, 5050));

        Assert.Equal("ipAddress", ex.ParamName);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(65535)]
    public async Task Constructor_AcceptsPortsAtTheLimits(int port)
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", port);

        Assert.False(mcp.IsConnected);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Constructor_RejectsPortOutOfRange(int port)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new McpCommunicationModule("127.0.0.1", port));

        Assert.Equal("port", ex.ParamName);
    }

    [Fact]
    public async Task ListToolsAsync_BeforeConnect_Throws()
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", 5050);

        await Assert.ThrowsAsync<InvalidOperationException>(() => mcp.ListToolsAsync());
    }

    [Fact]
    public async Task CallToolAsync_BeforeConnect_Throws()
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", 5050);

        await Assert.ThrowsAsync<InvalidOperationException>(() => mcp.CallToolAsync("send_json"));
    }

    [Fact]
    public async Task SendJsonAsync_ValidJsonBeforeConnect_Throws()
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", 5050);

        await Assert.ThrowsAsync<InvalidOperationException>(() => mcp.SendJsonAsync("""{"a":1}"""));
    }

    [Theory]
    [InlineData("")]
    [InlineData("{not json")]
    [InlineData("{\"a\":1")]
    [InlineData("{\"a\":1} trailing")]
    public async Task SendJsonAsync_InvalidJson_ThrowsArgumentException(string json)
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", 5050);

        // Invalid JSON is rejected before anything is sent, so no connection is needed.
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => mcp.SendJsonAsync(json));

        Assert.Equal("json", ex.ParamName);
    }

    [Fact]
    public async Task ConnectAsync_NothingListening_ThrowsHttpRequestException()
    {
        await using var mcp = new McpCommunicationModule("127.0.0.1", TestHosts.GetUnusedPort());

        await Assert.ThrowsAsync<HttpRequestException>(() => mcp.ConnectAsync());
        Assert.False(mcp.IsConnected);
    }

    [Fact]
    public async Task DisposeAsync_WithoutConnecting_DoesNotThrow()
    {
        var mcp = new McpCommunicationModule("127.0.0.1", 5050);

        await mcp.DisposeAsync();
        await mcp.DisposeAsync(); // disposing twice is safe
    }
}
```
{: file="McpDemoHttp.Tests/McpCommunicationModuleTests.cs" }

`[Theory]` with `[InlineData]` runs the same test once per data row, which is a compact way to cover many inputs.

### Testing the tool with a fake HTTP server

Here is the most reusable trick in the project. `SendJson` asks for an `IHttpClientFactory`, so in a test we can hand it a fake. Our fake is one class that is both the factory *and* the `HttpMessageHandler` that every `HttpClient` sends requests through. It records each request and returns whatever response we choose, so the tool can be tested without any network at all.

```csharp
using System.Net;
using System.Text;
using System.Text.Json;
using ModelContextProtocol;

namespace McpDemoHttp.Tests;

/// <summary>Tests for the MCP server's send_json tool, with the HTTP server replaced by a stub.</summary>
public class ForwardingToolsTests
{
    private static readonly Uri BaseAddress = new("http://backend.test:6060/");

    [Fact]
    public async Task SendJson_PostsToTheJsonEndpointOfTheHttpServer()
    {
        var stub = new StubHttpServer();

        await ForwardingTools.SendJson(stub, Json("""{"a":1}"""), CancellationToken.None);

        Assert.Equal(HttpMethod.Post, stub.Method);
        Assert.Equal(new Uri("http://backend.test:6060/json"), stub.RequestUri);
    }

    [Fact]
    public async Task SendJson_UsesTheHttpClientConfiguredForTheHttpServer()
    {
        var stub = new StubHttpServer();

        await ForwardingTools.SendJson(stub, Json("{}"), CancellationToken.None);

        Assert.Equal(ForwardingTools.HttpServerClient, stub.RequestedClientName);
    }

    [Theory]
    [InlineData("""{"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]}""")]
    [InlineData("""{"order":{"id":17,"items":[{"sku":"A1","qty":2}],"paid":true,"note":null}}""")]
    [InlineData("[1,2,3]")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    [InlineData("null")]
    public async Task SendJson_ForwardsTheJsonUnchangedAsTheRequestBody(string json)
    {
        var stub = new StubHttpServer();

        await ForwardingTools.SendJson(stub, Json(json), CancellationToken.None);

        Assert.Equal(json, stub.RequestBody);
    }

    [Fact]
    public async Task SendJson_SendsTheBodyAsUtf8Json()
    {
        var stub = new StubHttpServer();

        await ForwardingTools.SendJson(stub, Json("""{"a":1}"""), CancellationToken.None);

        Assert.Equal("application/json", stub.ContentType?.MediaType);
        Assert.Equal("utf-8", stub.ContentType?.CharSet);
    }

    [Fact]
    public async Task SendJson_ReturnsTheHttpServersResponseBody()
    {
        var stub = new StubHttpServer { ResponseBody = """{"received":{"a":1},"handledBy":"HttpServer"}""" };

        var result = await ForwardingTools.SendJson(stub, Json("""{"a":1}"""), CancellationToken.None);

        Assert.Equal("""{"received":{"a":1},"handledBy":"HttpServer"}""", result);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "400")]
    [InlineData(HttpStatusCode.NotFound, "404")]
    [InlineData(HttpStatusCode.InternalServerError, "500")]
    public async Task SendJson_HttpServerReturnsAnError_ThrowsMcpExceptionWithStatusAndBody(
        HttpStatusCode status, string expectedCode)
    {
        var stub = new StubHttpServer { ResponseStatus = status, ResponseBody = "something went wrong" };

        var ex = await Assert.ThrowsAsync<McpException>(
            () => ForwardingTools.SendJson(stub, Json("{}"), CancellationToken.None));

        Assert.Contains(expectedCode, ex.Message);
        Assert.Contains("something went wrong", ex.Message);
    }

    [Fact]
    public async Task SendJson_HttpServerUnreachable_ThrowsMcpExceptionNamingTheServer()
    {
        var stub = new StubHttpServer { SendFailure = new HttpRequestException("Connection refused") };

        var ex = await Assert.ThrowsAsync<McpException>(
            () => ForwardingTools.SendJson(stub, Json("{}"), CancellationToken.None));

        Assert.Contains("Could not reach the HTTP server", ex.Message);
        Assert.Contains(BaseAddress.ToString(), ex.Message);
        Assert.Contains("Connection refused", ex.Message);
    }

    private static JsonElement Json(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    /// <summary>Stands in for the HTTP server: records the request it receives and returns a canned response.</summary>
    private sealed class StubHttpServer : HttpMessageHandler, IHttpClientFactory
    {
        public HttpStatusCode ResponseStatus { get; init; } = HttpStatusCode.OK;
        public string ResponseBody { get; init; } = "{}";
        public Exception? SendFailure { get; init; }

        public string? RequestedClientName { get; private set; }
        public HttpMethod? Method { get; private set; }
        public Uri? RequestUri { get; private set; }
        public string? RequestBody { get; private set; }
        public System.Net.Http.Headers.MediaTypeHeaderValue? ContentType { get; private set; }

        public HttpClient CreateClient(string name)
        {
            RequestedClientName = name;
            return new HttpClient(this, disposeHandler: false) { BaseAddress = BaseAddress };
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Method = request.Method;
            RequestUri = request.RequestUri;
            ContentType = request.Content?.Headers.ContentType;
            RequestBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);

            if (SendFailure is not null)
                throw SendFailure;

            return new HttpResponseMessage(ResponseStatus)
            {
                Content = new StringContent(ResponseBody, Encoding.UTF8, "application/json"),
            };
        }
    }
}
```
{: file="McpDemoHttp.Tests/ForwardingToolsTests.cs" }

The test named `SendJson_ForwardsTheJsonUnchangedAsTheRequestBody` is the one that protects our "byte for byte" promise: if anyone ever swaps `GetRawText()` for something that re-serializes the JSON, it fails.

### Testing the HTTP server's endpoint

These tests start the real endpoint on a free port and send it real HTTP requests. They also pin down how it handles bad requests.

```csharp
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;

namespace McpDemoHttp.Tests;

/// <summary>Tests for the HTTP server's POST /json endpoint, called directly over HTTP (no MCP).</summary>
public class HttpServerTests : IAsyncLifetime
{
    private WebApplication _httpServer = null!;
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        _httpServer = await TestHosts.StartHttpServerAsync();
        _http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{TestHosts.PortOf(_httpServer)}/") };
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _httpServer.DisposeAsync();
    }

    [Theory]
    [InlineData("""{"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]}""")]
    [InlineData("""{"order":{"id":17,"items":[{"sku":"A1","qty":2}],"paid":true,"note":null}}""")]
    [InlineData("[1,2,3]")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    public async Task PostJson_ReturnsTheReceivedJsonAndWhoHandledIt(string json)
    {
        using var response = await _http.PostAsync("json", JsonBody(json));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(json, body.RootElement.GetProperty("received").GetRawText());
        Assert.Equal("HttpServer", body.RootElement.GetProperty("handledBy").GetString());
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("{\"a\":1")]
    [InlineData("")]
    public async Task PostJson_InvalidJson_ReturnsBadRequest(string body)
    {
        using var response = await _http.PostAsync("json", JsonBody(body));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostJson_BodyIsNotSentAsJson_ReturnsUnsupportedMediaType()
    {
        using var response = await _http.PostAsync("json", new StringContent("""{"a":1}""", Encoding.UTF8, "text/plain"));

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
    }

    [Fact]
    public async Task GetJson_ReturnsMethodNotAllowed()
    {
        using var response = await _http.GetAsync("json");

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    [Fact]
    public async Task UnknownPath_ReturnsNotFound()
    {
        using var response = await _http.PostAsync("nope", JsonBody("{}"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private static StringContent JsonBody(string json) => new(json, Encoding.UTF8, "application/json");
}
```
{: file="McpDemoHttp.Tests/HttpServerTests.cs" }

`IAsyncLifetime` gives each test a fresh server: xUnit calls `InitializeAsync` before every test and `DisposeAsync` after it.

### Testing the whole chain

Finally, the end-to-end tests start *both* servers, point the MCP server at the HTTP server, and drive them with the real `McpCommunicationModule`, exactly like the console client does.

{% raw %}
```csharp
using System.Text.Json;
using Microsoft.AspNetCore.Builder;

namespace McpDemoHttp.Tests;

/// <summary>
/// End-to-end tests of the whole chain, McpClient -> McpServer -> HttpServer,
/// using the real McpCommunicationModule against servers running on loopback.
/// </summary>
public class PipelineTests : IAsyncLifetime
{
    private WebApplication _httpServer = null!;
    private WebApplication _mcpServer = null!;
    private McpCommunicationModule _mcp = null!;

    public async Task InitializeAsync()
    {
        _httpServer = await TestHosts.StartHttpServerAsync();
        _mcpServer = await TestHosts.StartMcpServerAsync(new Uri(_httpServer.Urls.First()));

        _mcp = new McpCommunicationModule("127.0.0.1", TestHosts.PortOf(_mcpServer));
        await _mcp.ConnectAsync();
    }

    public async Task DisposeAsync()
    {
        await _mcp.DisposeAsync();
        await _mcpServer.DisposeAsync();
        await _httpServer.DisposeAsync();
    }

    [Fact]
    public void ConnectAsync_ReportsConnectedAndServerInfo()
    {
        Assert.True(_mcp.IsConnected);
        Assert.False(string.IsNullOrEmpty(_mcp.ServerName));
        Assert.False(string.IsNullOrEmpty(_mcp.ServerVersion));
    }

    [Fact]
    public async Task ConnectAsync_WhenAlreadyConnected_Throws()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => _mcp.ConnectAsync());
    }

    [Fact]
    public async Task ListToolsAsync_ReturnsOnlyTheSendJsonTool()
    {
        var tools = await _mcp.ListToolsAsync();

        var tool = Assert.Single(tools);
        Assert.Equal("send_json", tool.Name);
        Assert.False(string.IsNullOrEmpty(tool.Description));
    }

    [Theory]
    [InlineData("""{"user":"bob","action":"login","attempts":3,"tags":["demo","mcp"]}""")]
    [InlineData("""{"order":{"id":17,"items":[{"sku":"A1","qty":2}],"paid":true,"note":null}}""")]
    [InlineData("[1,2,3]")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    [InlineData("""{"text":"héllo wörld ✓ 日本語"}""")]
    public async Task SendJsonAsync_JsonReachesTheHttpServerAndItsResponseComesBack(string json)
    {
        var response = await _mcp.SendJsonAsync(json);

        using var sent = JsonDocument.Parse(json);
        using var body = JsonDocument.Parse(response);
        Assert.True(JsonElement.DeepEquals(sent.RootElement, body.RootElement.GetProperty("received")));
        Assert.Equal("HttpServer", body.RootElement.GetProperty("handledBy").GetString());
    }

    [Fact]
    public async Task SendJsonAsync_CanBeCalledRepeatedlyOnOneConnection()
    {
        for (var i = 0; i < 5; i++)
        {
            var response = await _mcp.SendJsonAsync($$"""{"n":{{i}}}""");

            using var body = JsonDocument.Parse(response);
            Assert.Equal(i, body.RootElement.GetProperty("received").GetProperty("n").GetInt32());
        }
    }

    [Fact]
    public async Task CallToolAsync_UnknownTool_Throws()
    {
        await Assert.ThrowsAnyAsync<Exception>(() => _mcp.CallToolAsync("no_such_tool"));
    }

    [Fact]
    public async Task SendJsonAsync_HttpServerIsDown_ThrowsWithAClearMessage()
    {
        // A second MCP server whose HTTP server address has nothing listening on it.
        await using var mcpServer = await TestHosts.StartMcpServerAsync(
            new Uri($"http://127.0.0.1:{TestHosts.GetUnusedPort()}/"));
        await using var mcp = new McpCommunicationModule("127.0.0.1", TestHosts.PortOf(mcpServer));
        await mcp.ConnectAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => mcp.SendJsonAsync("""{"a":1}"""));

        Assert.Contains("send_json", ex.Message);
        Assert.Contains("Could not reach the HTTP server", ex.Message);
    }
}
```
{: file="McpDemoHttp.Tests/PipelineTests.cs" }
{% endraw %}

`JsonElement.DeepEquals` compares two JSON values by meaning rather than by text, so the test doesn't care about differences such as how non-ASCII characters are escaped on the way back.

### Run the tests

Stop the servers you started by hand (they don't affect the tests, but it keeps things tidy), then from the solution folder:

```bash
dotnet test
```

```text
Passed!  - Failed: 0, Passed: 58, Skipped: 0, Total: 58
```

Fifty-eight green tests, and the whole suite runs in a couple of seconds.

## Recap

Here's what each piece does, now that you've built them all:

| Project | Its job | Key idea |
|---|---|---|
| `HttpServer` | The existing API. Receives JSON on `POST /json`, logs it, echoes it. | Bind the body to `JsonElement` to accept any JSON. |
| `McpServer` | The adapter. Publishes `send_json` and forwards each call. | A tool is a static method with attributes; parameters come from arguments, DI and the request. |
| `McpClient` | The caller. Connects by IP and port and sends JSON. | `McpClient.CreateAsync` + `HttpClientTransport` does the handshake; `CallToolAsync` unwraps the result. |
| `McpDemoHttp.Tests` | Proof that it all works. | Fake the HTTP client factory to test tools without a network. |

## Before you use this for real

> **Everything here is unencrypted and unauthenticated.** Anyone who can reach port 5050 can call `send_json`, and anyone on the network path can read the traffic. That's why both servers listen on `127.0.0.1` by default. Keep it on loopback until you've added the protections below.
{: .prompt-danger }

- **Encrypt the traffic.** Serve the MCP endpoint over HTTPS by giving Kestrel a certificate with `listen.UseHttps(certificate)`, and have the client verify it.
- **Require authentication.** `app.MapMcp().RequireAuthorization()` with an API key or JWT scheme, plus a matching header on the client's `HttpClient`.
- **Map real endpoints.** Add one `[McpServerTool]` method per backend operation, each calling `Forward` with its own path and HTTP method.
- **Pass context through.** Forward a correlation ID from the MCP request to the backend so one log search finds both sides of a call.
- **Plug in an AI client.** Because the server speaks standard MCP over Streamable HTTP, any MCP-capable application can list and call `send_json` the same way our C# client does.

Happy building!
