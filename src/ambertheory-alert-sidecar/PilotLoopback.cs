using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace AmberTheory.AlertSidecar;

// [WHY / INVARIANT]: A connection pool belongs to one port and one DER pin. Reject a
// different destination before even opening a socket, including on reused connections.
internal sealed class PilotLoopback(int port, HttpMessageHandler transport) : DelegatingHandler(transport)
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (request.RequestUri is not { Scheme: "https", Host: "127.0.0.1", UserInfo: "" } uri
            || uri.Port != port || request.Headers.Host != null)
            throw new InvalidDataException("Pilot HTTPS destination differs from its pinned endpoint.");
        return base.SendAsync(request, ct);
    }

    internal static HttpClient Client(int port, string pin, bool synthetic, int timeoutSeconds = 8)
    {
        if (port is < 1 or > 65535 || !CancellationReceiptProof.IsHash(pin))
            throw new InvalidDataException("Invalid pilot HTTPS endpoint or certificate pin.");
        var transport = new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false };
        if (synthetic)
        {
            // No system roots, AIA downloads or online revocation for the one-day self-signed leaf.
            transport.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust, DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck
            };
        }
        transport.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            Accept(certificate as X509Certificate2, chain, errors, pin, synthetic);
        return new HttpClient(new PilotLoopback(port, transport)) { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
    }

    internal static bool Accept(X509Certificate2? leaf, X509Chain? chain, SslPolicyErrors errors, string pin, bool synthetic)
    {
        if (leaf == null || CancellationReceiptProof.Hash(leaf.RawData) != pin) return false;
        if (!synthetic) return errors == SslPolicyErrors.None;
        var now = DateTime.UtcNow;
        return leaf.NotBefore.ToUniversalTime() <= now && now < leaf.NotAfter.ToUniversalTime()
            && leaf.Extensions.OfType<X509BasicConstraintsExtension>().Any(c => !c.CertificateAuthority)
            && chain is { ChainElements.Count: 1 }
            && (errors == SslPolicyErrors.None || errors == SslPolicyErrors.RemoteCertificateChainErrors
                && chain.ChainStatus is [{ Status: X509ChainStatusFlags.UntrustedRoot }]);
    }
}
