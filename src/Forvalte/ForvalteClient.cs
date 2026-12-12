using System.Net.Http.Headers;
using System.Text.Json;

namespace Forvalte;

public sealed class ForvalteClient(HttpClient httpClient, string baseUrl, string apiKey, string? userToken = null)
{
    private const string UserTokenHeader = "X-Forvalte-User-Token";
    private readonly string _baseUrl = baseUrl.TrimEnd('/');

    public Task<JsonElement> GetOfferingsAsync(CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Get, "/v1/offerings", cancellationToken);

    public Task<JsonElement> IdentifyAsync(string customerId, string? name = null, string? email = null,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Put, CustomerPath(customerId), cancellationToken, Encode(writer =>
        {
            if (name != null) writer.WriteString("name", name);
            if (email != null) writer.WriteString("email", email);
        }));

    public Task<JsonElement> GetEntitlementAsync(string customerId, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Get, CustomerPath(customerId, "entitlement"), cancellationToken);

    public Task<JsonElement> CreateCheckoutAsync(string customerId, string offeringId, long? quantity = null,
        string? email = null, string? idempotencyKey = null, CancellationToken cancellationToken = default,
        string? provider = null) =>
        SendAsync(HttpMethod.Post, CustomerPath(customerId, "checkout"), cancellationToken, Encode(writer =>
        {
            writer.WriteString("offeringId", offeringId);
            if (quantity.HasValue) writer.WriteNumber("quantity", quantity.Value);
            if (email != null) writer.WriteString("email", email);
            if (provider != null) writer.WriteString("provider", provider);
        }), idempotencyKey ?? Guid.NewGuid().ToString());

    public Task<JsonElement> CreatePortalAsync(string customerId, string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, CustomerPath(customerId, "portal"), cancellationToken,
            "{}"u8.ToArray(), idempotencyKey ?? Guid.NewGuid().ToString());

    public Task<JsonElement> ExchangeLicenseAsync(string app, JsonElement evidence, string? label = null,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, $"/v1/apps/{Uri.EscapeDataString(app)}/licenses/exchange", cancellationToken,
            Encode(writer =>
            {
                writer.WritePropertyName("evidence");
                evidence.WriteTo(writer);
                if (label != null) writer.WriteString("label", label);
            }), authenticated: false);

    public Task<JsonElement> IssueDirectLicenseAsync(string planId, string? customerId = null,
        string? expiresAt = null, long? capacity = null, string? label = null, string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, "/v1/licenses", cancellationToken, Encode(writer =>
        {
            writer.WriteString("planId", planId);
            if (customerId != null) writer.WriteString("customerId", customerId);
            WriteLicenseChanges(writer, expiresAt, capacity, label);
        }), idempotencyKey ?? Guid.NewGuid().ToString());

    public Task<JsonElement> ExtendLicenseAsync(string licenseId, string? expiresAt = null, long? capacity = null,
        string? label = null, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Patch, $"/v1/licenses/{Uri.EscapeDataString(licenseId)}", cancellationToken,
            Encode(writer => WriteLicenseChanges(writer, expiresAt, capacity, label)));

    public Task<JsonElement> RevokeLicenseAsync(string licenseId, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Delete, $"/v1/licenses/{Uri.EscapeDataString(licenseId)}", cancellationToken);

    private static void WriteLicenseChanges(Utf8JsonWriter writer, string? expiresAt, long? capacity, string? label)
    {
        if (expiresAt != null) writer.WriteString("expiresAt", expiresAt);
        if (capacity.HasValue) writer.WriteNumber("capacity", capacity.Value);
        if (label != null) writer.WriteString("label", label);
    }

    public static JsonElement BuildMicrosoftTransactionPayload(string storeId, string collectionsId,
        string? purchaseContextId = null, string? trackingId = null)
    {
        using var document = JsonDocument.Parse(Encode(writer =>
        {
            writer.WriteString("storeId", storeId);
            writer.WriteString("collectionsId", collectionsId);
            if (purchaseContextId != null) writer.WriteString("purchaseContextId", purchaseContextId);
            if (trackingId != null) writer.WriteString("trackingId", trackingId);
        }));
        return document.RootElement.Clone();
    }

    private static string CustomerPath(string id) => $"/v1/customers/{Uri.EscapeDataString(id)}";
    private static string CustomerPath(string id, string action) => $"{CustomerPath(id)}/{action}";

    private static byte[] Encode(Action<Utf8JsonWriter> write)
    {
        var buffer = new System.Buffers.ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        write(writer);
        writer.WriteEndObject();
        writer.Flush();
        return buffer.WrittenSpan.ToArray();
    }

    private async Task<JsonElement> SendAsync(HttpMethod method, string path, CancellationToken cancellationToken,
        byte[]? body = null, string? idempotencyKey = null, bool authenticated = true)
    {
        // HttpClient fills in missing request headers from its defaults.
        if ((!authenticated && httpClient.DefaultRequestHeaders.Contains("Authorization")) ||
            ((!authenticated || string.IsNullOrEmpty(userToken)) && httpClient.DefaultRequestHeaders.Contains(UserTokenHeader)))
            throw new InvalidOperationException("Configure Forvalte credentials on ForvalteClient, not HttpClient.");

        using var request = new HttpRequestMessage(method, _baseUrl + path);
        request.Headers.Accept.ParseAdd("application/json");
        if (authenticated)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            if (!string.IsNullOrEmpty(userToken)) request.Headers.Add(UserTokenHeader, userToken);
        }
        if (idempotencyKey != null) request.Headers.Add("Idempotency-Key", idempotencyKey);
        if (body != null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }

        using var response = await httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        JsonElement error = default;
        try
        {
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode) return document.RootElement.Clone();
            if (document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("error", out var value))
                error = value.Clone();
        }
        catch (JsonException) when (!response.IsSuccessStatusCode) { }

        string? Field(string name) => error.ValueKind == JsonValueKind.Object && error.TryGetProperty(name, out var field)
            && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

        int status = (int)response.StatusCode;
        string? requestId = response.Headers.TryGetValues("X-Request-Id", out var ids) ? ids.FirstOrDefault() : null;
        throw new ForvalteException(status, Field("code") ?? $"http_{status}", Field("message") ?? response.ReasonPhrase ?? $"HTTP {status}",
            Field("requestId") ?? requestId, Field("nextAction"));
    }
}

public sealed class ForvalteException(int status, string code, string message, string? requestId, string? nextAction) : Exception(message)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
    public string? RequestId { get; } = requestId;
    public string? NextAction { get; } = nextAction;
    public bool Retryable => Status == 503 || NextAction == "retry";
}
