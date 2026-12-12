# Forvalte for .NET and Unity

The `Forvalte` package targets .NET 8 and .NET Standard 2.1.

## Install from NuGet

```sh
dotnet add package Forvalte --version 1.1.0
```

## ASP.NET Core

Use an `HttpClient` from `IHttpClientFactory` and load the server API key from your
secret store. Pass the stable customer ID only after authorizing the caller to act
for that customer.

```csharp
using Forvalte;

var billing = new ForvalteClient(http, "https://api.forvalte.com", serverKey);
await billing.IdentifyAsync(customerId, name: displayName, email: email, cancellationToken: ct);
var offerings = (await billing.GetOfferingsAsync(ct)).GetProperty("offerings");
var checkout = await billing.CreateCheckoutAsync(customerId, "team_monthly", quantity: 4,
    idempotencyKey: checkoutOperationId, cancellationToken: ct);
var checkoutUrl = checkout.GetProperty("url").GetString();
```

`IdentifyAsync` records or updates a customer at signup, login, or backfill; omit `name` or `email` (`null`) to preserve stored values, or pass `""` to clear them. `CreatePortalAsync` returns a management URL. Call `GetEntitlementAsync` to refresh
access after the customer returns. Responses are `JsonElement` values using the API's
field names. `ForvalteException` exposes the HTTP status, error code, request ID and
next action. For checkout and portal retries, supply the same idempotency key and
parameters for the same operation. The SDK generates a fresh key when omitted.

For incoming Forvalte events, read the raw ASP.NET request body before parsing it.
Pass its bytes and the `Forvalte-Signature` header to
`WebhookVerifier.Verify(signatureHeader, bodyBytes, webhookSecret)`. Process the event
only when verification succeeds. The default timestamp tolerance is five minutes.

## WinUI, WPF and .NET MAUI

For direct client calls, reuse an `HttpClient` and construct `ForvalteClient` with a
publishable key and the signed-in user's token. Keep credentials off the default HTTP
headers. Keep server API keys and webhook secrets on your server.

For Windows Store integrations, `ForvalteClient.BuildMicrosoftTransactionPayload(storeId,
collectionsId, purchaseContextId, trackingId)` builds the JSON body for the Microsoft
transaction endpoint once your deployment supports it. Get the collections ID through
the Windows Store APIs and send the payload for server-side verification. [Microsoft Store collections ID](https://learn.microsoft.com/en-us/uwp/api/windows.services.store.storecontext.getcustomercollectionsidasync)

## Unity 2021+

Set **Player Settings → Other Settings → API Compatibility Level** to **.NET Standard**.
Import `Forvalte.dll` (netstandard2.1, from `dotnet build`) and resolve its
`System.Text.Json` package and transitive dependencies for the same profile. With a
manual import, place the compatible managed DLLs in `Assets/Plugins`. License
verification is managed C# and requires no native Ed25519 plugin. [Unity .NET profile support](https://docs.unity3d.com/2021.3/Documentation/Manual/dotnetProfileSupport.html)

Feed Apple or Google one-time purchase evidence from your store integration to
`ExchangeLicenseAsync(appId, evidence)`. The `evidence` JSON object contains `provider`
and either `signedTransaction` (Apple) or `purchaseToken` (Google). Verify the returned
`license` offline against a trusted public key configured for your app.

```csharp
bool valid = LicenseVerifier.Verify(signedLicense, trustedPublicKeyBase64Url);
```

## Build and test

```sh
mise exec dotnet@8 -- dotnet test sdk/dotnet/Forvalte.sln --configuration Release
mise exec dotnet@8 -- dotnet pack sdk/dotnet/src/Forvalte/Forvalte.csproj --configuration Release --no-build
```
