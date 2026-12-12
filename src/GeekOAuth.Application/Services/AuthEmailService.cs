using System.Net;
using System.Net.Mail;
using GeekOAuth.Abstractions.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Serilog;

namespace GeekOAuth.Application.Services;

public sealed class AuthEmailService(IConfiguration config, IHostEnvironment environment) : IAuthEmailService
{
    private static readonly Serilog.ILogger Logger = Log.ForContext<AuthEmailService>();

    public bool IsDeliveryAvailable =>
        environment.IsDevelopment() || !string.IsNullOrWhiteSpace(config["SMTP_HOST"]);

    public Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken = default) =>
        SendAsync(email, "Confirm your Geek account", $"Confirm your email:\n\n{confirmationLink}", cancellationToken);

    public Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken = default) =>
        SendAsync(email, "Reset your Geek password", $"Reset your password:\n\n{resetLink}", cancellationToken);

    public Task SendTwoFactorCodeAsync(string email, string code, CancellationToken cancellationToken = default) =>
        SendAsync(
            email,
            $"Your Geek sign-in code: {code}",
            $"Your code is {code}. It works for a few minutes.\n\nIf you did not just sign in or change a security setting, change your password now.",
            cancellationToken);

    public Task SendBusinessInvitationAsync(string email, string acceptLink, CancellationToken cancellationToken = default) =>
        SendAsync(
            email,
            "You're invited to a Geek-Cater business",
            $"You've been invited to join a business on Geek-Cater. Sign in with this email address and accept:\n\n{acceptLink}\n\nThe invitation works once and expires in 7 days.",
            cancellationToken);

    private async Task SendAsync(string to, string subject, string body, CancellationToken cancellationToken)
    {
        // The body carries a live confirmation or reset token, or a two-factor code, so it is only ever written to the log in Development.
        if (environment.IsDevelopment())
        {
            Logger.Information("Auth email (dev/log): To={To} Subject={Subject} Body={Body}", to, subject, body);
            return;
        }

        if (!IsDeliveryAvailable)
            throw new InvalidOperationException(
                $"Cannot send \"{subject}\": SMTP_HOST is not configured and the environment is not Development.");

        using var client = new SmtpClient(config["SMTP_HOST"], int.Parse(config["SMTP_SUBMISSION_PORT"] ?? "587", System.Globalization.CultureInfo.InvariantCulture))
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(config["SMTP_USER"], config["SMTP_PASSWORD"]),
        };

        using var message = new MailMessage(config["SMTP_FROM"] ?? config["SMTP_USER"]!, to, subject, body);
        await client.SendMailAsync(message, cancellationToken);
    }
}
