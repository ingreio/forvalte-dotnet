using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Forvalte.Tests;

public sealed class ClientTests
{
    private const string BaseUrl = "https://billing.example.test/prefix";
    private const string Customer = "owner/with space";
    private const string CustomerUrl = BaseUrl + "/v1/customers/owner%2Fwith%20space/";

    [Fact]
    public async Task OfferingsUsesPublishableKeyAndUserToken()
    {
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Get, BaseUrl + "/v1/offerings", token: "user-token");
            Assert.Null(request.Content);
            Assert.False(request.Headers.Contains("Idempotency-Key"));
            return Ok("""{"offerings":[{"id":"lifetime_once","newField":true}]}""");
        }));
        var client = new ForvalteClient(http, BaseUrl + "//", "test-key", "user-token");
        var offerings = await client.GetOfferingsAsync();
        Assert.True(offerings.GetProperty("offerings")[0].GetProperty("newField").GetBoolean());
    }

    [Fact]
    public async Task EntitlementUsesEscapedCustomerAndServerKey()
    {
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Get, CustomerUrl + "entitlement");
            Assert.Null(request.Content);
            return Ok("""{"status":"active","capacity":4}""");
        }));
        var entitlement = await new ForvalteClient(http, BaseUrl, "test-key").GetEntitlementAsync(Customer);
        Assert.Equal(4, entitlement.GetProperty("capacity").GetInt32());
    }

    [Theory]
    [InlineData(null, null, null, "{}")]
    [InlineData("Ada", null, "user-token", """{"name":"Ada"}""")]
    [InlineData("", "", null, """{"name":"","email":""}""")]
    public async Task IdentifySendsPutAndPreservesOmittedFields(string? name, string? email, string? userToken, string expected)
    {
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Put, CustomerUrl.TrimEnd('/'), token: userToken);
            Assert.False(request.Headers.Contains("Idempotency-Key"));
            AssertJson(request, expected);
            return Ok("""{"id":"owner/with space"}""");
        }));
        var result = await new ForvalteClient(http, BaseUrl, "test-key", userToken).IdentifyAsync(Customer, name, email);
        Assert.Equal(Customer, result.GetProperty("id").GetString());
    }

    [Theory]
    [InlineData(null, null, null, null, """{"offeringId":"team"}""")]
    [InlineData(4, "owner@example.test", "retry-key", null, """{"offeringId":"team","quantity":4,"email":"owner@example.test"}""")]
    [InlineData(2, null, "pp-key", "paypal", """{"offeringId":"team","quantity":2,"provider":"paypal"}""")]
    [InlineData(2, null, "polar-key", "polar", """{"offeringId":"team","quantity":2,"provider":"polar"}""")]
    [InlineData(2, null, "paddle-key", "paddle", """{"offeringId":"team","quantity":2,"provider":"paddle"}""")]
    [InlineData(2, null, "square-key", "square", """{"offeringId":"team","quantity":2,"provider":"square"}""")]
    public async Task CheckoutEncodesBodyAndSendsIdempotencyKey(int? quantity, string? email, string? key, string? provider, string expected)
    {
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Post, CustomerUrl + "checkout");
            string sentKey = Assert.Single(request.Headers.GetValues("Idempotency-Key"));
            if (key == null) Assert.True(Guid.TryParse(sentKey, out _));
            else Assert.Equal(key, sentKey);
            AssertJson(request, expected);
            return Ok($$"""{"provider":"{{provider ?? "stripe"}}","url":"https://checkout.example.test/"}""");
        }));
        var result = await new ForvalteClient(http, BaseUrl, "test-key").CreateCheckoutAsync(Customer, "team", quantity, email, key, provider: provider);
        Assert.Equal(provider ?? "stripe", result.GetProperty("provider").GetString());
    }

    [Fact]
    public async Task PortalSendsEmptyObjectAndGeneratesIdempotencyKey()
    {
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Post, CustomerUrl + "portal");
            Assert.True(Guid.TryParse(Assert.Single(request.Headers.GetValues("Idempotency-Key")), out _));
            AssertJson(request, "{}");
            return Ok("""{"provider":"stripe","url":"https://portal.example.test/"}""");
        }));
        var result = await new ForvalteClient(http, BaseUrl, "test-key").CreatePortalAsync(Customer);
        Assert.Equal("https://portal.example.test/", result.GetProperty("url").GetString());
    }

    [Theory]
    [InlineData("""{"provider":"apple","signedTransaction":"fixture"}""", null)]
    [InlineData("""{"provider":"google","purchaseToken":"fixture"}""", "Buyer")]
    public async Task ExchangeSendsOnlyEvidenceAndOptionalLabel(string evidence, string? label)
    {
        using var input = JsonDocument.Parse(evidence);
        using var http = new HttpClient(new Stub(request =>
        {
            AssertRequest(request, HttpMethod.Post, BaseUrl + "/v1/apps/my%20app/licenses/exchange", auth: false);
            Assert.False(request.Headers.Contains("Idempotency-Key"));
            string expected = "{\"evidence\":" + evidence + (label == null ? "}" : ",\"label\":\"Buyer\"}");
            AssertJson(request, expected);
            return Ok("""{"license":"fixture","licenseKey":"fixture","keyId":"key-1"}""");
        }));
        var result = await new ForvalteClient(http, BaseUrl, "test-key", "user-token").ExchangeLicenseAsync("my app", input.RootElement, label);
        Assert.Equal("key-1", result.GetProperty("keyId").GetString());
    }

    [Fact]
    public async Task DirectLicensesUseServerKeyAndPreserveEmptyExpiry()
    {
        using var http = new HttpClient(new Stub(request =>
        {
            if (request.Method == HttpMethod.Post)
            {
                AssertRequest(request, HttpMethod.Post, BaseUrl + "/v1/licenses");
                Assert.Equal("retry-key", Assert.Single(request.Headers.GetValues("Idempotency-Key")));
                AssertJson(request, """{"planId":"pro","customerId":"buyer","capacity":3}""");
                return Ok("""{"id":"lic/1","license":"fixture","licenseKey":"fixture-key","keyId":"k1"}""");
            }
            const string url = BaseUrl + "/v1/licenses/lic%2F1";
            if (request.Method == HttpMethod.Patch)
            {
                AssertRequest(request, HttpMethod.Patch, url);
                AssertJson(request, """{"expiresAt":"","label":""}""");
                return Ok("""{"id":"lic/1","license":"new-fixture","keyId":"k1"}""");
            }
            AssertRequest(request, HttpMethod.Delete, url);
            Assert.Null(request.Content);
            return Ok("""{"id":"lic/1","revoked":true}""");
        }));
        var client = new ForvalteClient(http, BaseUrl, "test-key");
        var issued = await client.IssueDirectLicenseAsync("pro", customerId: "buyer", capacity: 3, idempotencyKey: "retry-key");
        var id = issued.GetProperty("id").GetString()!;
        var extended = await client.ExtendLicenseAsync(id, expiresAt: "", label: "");
        Assert.Equal(id, extended.GetProperty("id").GetString());
        Assert.True((await client.RevokeLicenseAsync(id)).GetProperty("revoked").GetBoolean());
    }

    [Fact]
    public async Task ExchangeRejectsDefaultAuthorizationHeaderBeforeSending()
    {
        using var http = new HttpClient(new Stub(_ => throw new InvalidOperationException("Unexpected request.")));
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "test-key");
        using var evidence = JsonDocument.Parse("{}");
        var client = new ForvalteClient(http, BaseUrl, "test-key");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => client.ExchangeLicenseAsync("app", evidence.RootElement));
        Assert.Contains("Configure Forvalte credentials", error.Message);
    }

    [Fact]
    public void MicrosoftPayloadOmitsAbsentOptionalFields()
    {
        var minimal = ForvalteClient.BuildMicrosoftTransactionPayload("store", "collections");
        Assert.Equal("""{"storeId":"store","collectionsId":"collections"}""", minimal.GetRawText());
        var full = ForvalteClient.BuildMicrosoftTransactionPayload("store", "collections", "context", "tracking");
        Assert.Equal("""{"storeId":"store","collectionsId":"collections","purchaseContextId":"context","trackingId":"tracking"}""", full.GetRawText());
    }

    [Fact]
    public async Task DecodesStructuredError()
    {
        using var http = new HttpClient(new Stub(_ => new HttpResponseMessage(HttpStatusCode.Conflict)
        {
            Content = new StringContent("""{"error":{"code":"billing_conflict","message":"Try again","requestId":"req-body","nextAction":"retry"}}""")
        }));
        var client = new ForvalteClient(http, BaseUrl, "test-key");
        var error = await Assert.ThrowsAsync<ForvalteException>(() => client.GetEntitlementAsync(Customer));
        Assert.Equal(409, error.Status);
        Assert.Equal("billing_conflict", error.Code);
        Assert.Equal("Try again", error.Message);
        Assert.Equal("req-body", error.RequestId);
        Assert.Equal("retry", error.NextAction);
        Assert.True(error.Retryable);
    }

    [Theory]
    [InlineData("upstream is down")]
    [InlineData("""{"error":{"code":55}}""")]
    public async Task HandlesNonstandardErrorAndFallsBackToRequestIdHeader(string body)
    {
        using var http = new HttpClient(new Stub(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
        {
            Headers = { { "X-Request-Id", "req-header" } },
            Content = new StringContent(body)
        }));
        var client = new ForvalteClient(http, BaseUrl, "test-key");
        var error = await Assert.ThrowsAsync<ForvalteException>(() => client.GetOfferingsAsync());
        Assert.Equal("http_503", error.Code);
        Assert.Equal("req-header", error.RequestId);
        Assert.True(error.Retryable);
    }

    private static void AssertRequest(HttpRequestMessage request, HttpMethod method, string url, bool auth = true, string? token = null)
    {
        Assert.Equal(method, request.Method);
        Assert.Equal(url, request.RequestUri!.AbsoluteUri);
        Assert.Equal("application/json", Assert.Single(request.Headers.Accept).MediaType);
        Assert.Equal(auth ? "Bearer test-key" : null, request.Headers.Authorization?.ToString());
        request.Headers.TryGetValues("X-Forvalte-User-Token", out var values);
        Assert.Equal(token, values?.Single());
    }

    private static void AssertJson(HttpRequestMessage request, string json)
    {
        Assert.Equal("application/json", request.Content!.Headers.ContentType!.MediaType);
        Assert.Equal(json, request.Content.ReadAsStringAsync().GetAwaiter().GetResult());
    }

    private static HttpResponseMessage Ok(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json) };

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(send(request));
    }
}
