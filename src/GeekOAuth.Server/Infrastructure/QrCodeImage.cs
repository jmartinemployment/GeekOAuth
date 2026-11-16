using System.Text;
using QRCoder;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Renders a payload as an SVG QR code in a <c>data:</c> URI for an <c>&lt;img&gt;</c>. The server draws it, so the
/// authenticator secret never goes to a third-party QR service, and the page needs no script.
/// </summary>
internal static class QrCodeImage
{
    public static string ToSvgDataUri(string payload)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, QRCodeGenerator.ECCLevel.M);
        var svg = new SvgQRCode(data).GetGraphic(pixelsPerModule: 5);
        return "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svg));
    }
}
