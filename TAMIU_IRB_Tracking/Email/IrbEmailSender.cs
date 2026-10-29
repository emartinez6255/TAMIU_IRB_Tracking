using System.Net;
using System.Net.Mail;

namespace TAMIU_IRB_Tracking.Email
{
    // Sends email through an SMTP server (Gmail, Outlook/Office 365, or the university relay).
    // Used by both new tools:
    //   - IRB Progress Mail (EmailAlertService.cs): assignment and progress emails
    //   - IRB Account Recovery (PasswordResetController.cs): password reset links
    //
    // Settings come from the "Email" section of appsettings.json, and the password from
    // User Secrets (never commit it to GitHub):
    //   "Email": { "Host": "smtp.gmail.com", "Port": 587, "EnableSsl": true,
    //              "UserName": "...", "Password": "...", "FromAddress": "...",
    //              "FromName": "TAMIU IRB Tracking", "AppBaseUrl": "https://localhost:7243" }
    //
    // When Host or FromAddress is empty, IsConfigured is false: nothing is sent, nothing
    // crashes, and the app behaves exactly as it did before these tools were added.
    public sealed class IrbEmailSender
    {
        private readonly string? _host;
        private readonly int _port;
        private readonly bool _enableSsl;
        private readonly string? _userName;
        private readonly string? _password;
        private readonly string? _fromAddress;
        private readonly string _fromName;
        private readonly ILogger<IrbEmailSender> _logger;

        public IrbEmailSender(IConfiguration configuration, ILogger<IrbEmailSender> logger)
        {
            var section = configuration.GetSection("Email");
            _host = section["Host"];
            _port = int.TryParse(section["Port"], out int port) ? port : 587;
            _enableSsl = !bool.TryParse(section["EnableSsl"], out bool ssl) || ssl;   // default: true
            _userName = section["UserName"];
            _password = section["Password"];
            _fromAddress = section["FromAddress"];
            _fromName = string.IsNullOrWhiteSpace(section["FromName"]) ? "TAMIU IRB Tracking" : section["FromName"]!;
            AppBaseUrl = section["AppBaseUrl"]?.TrimEnd('/');
            _logger = logger;
        }

        public bool IsConfigured => !string.IsNullOrWhiteSpace(_host) && !string.IsNullOrWhiteSpace(_fromAddress);

        // Address of the website, used for the "Open the IRB Tracking System" button in alert emails
        // (the background service has no web request to read it from). Optional.
        public string? AppBaseUrl { get; }

        // Returns true when the SMTP server accepted the message. Never throws.
        public async Task<bool> SendAsync(string toAddress, string subject, string htmlBody, CancellationToken cancellationToken = default)
        {
            if (!IsConfigured)
            {
                _logger.LogInformation("Email is not configured (Email:Host / Email:FromAddress); \"{Subject}\" to {To} was not sent.", subject, toAddress);
                return false;
            }

            if (string.IsNullOrWhiteSpace(toAddress))
                return false;

            try
            {
                using var message = new MailMessage
                {
                    From = new MailAddress(_fromAddress!, _fromName),
                    Subject = subject,
                    Body = htmlBody,
                    IsBodyHtml = true,
                };
                message.To.Add(new MailAddress(toAddress.Trim()));

                using var client = new SmtpClient(_host!, _port)
                {
                    EnableSsl = _enableSsl,
                    DeliveryMethod = SmtpDeliveryMethod.Network,
                    Timeout = 30_000,
                };

                if (!string.IsNullOrWhiteSpace(_userName))
                    client.Credentials = new NetworkCredential(_userName, _password);

                await client.SendMailAsync(message, cancellationToken);
                _logger.LogInformation("Email \"{Subject}\" sent to {To}", subject, toAddress);
                return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Email \"{Subject}\" to {To} could not be sent", subject, toAddress);
                return false;
            }
        }

        // The shared look of every email: maroon header, the message, an optional button.
        // Every value passed in is HTML-encoded here, so callers pass plain text.
        public static string BuildHtml(string heading, string greetingName, IEnumerable<string> paragraphs, string? buttonText = null, string? buttonUrl = null)
        {
            string Enc(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

            string body = string.Concat(paragraphs.Select(p =>
                $"<p style=\"margin:0 0 14px;line-height:1.5;\">{Enc(p)}</p>"));

            string button = string.IsNullOrWhiteSpace(buttonText) || string.IsNullOrWhiteSpace(buttonUrl)
                ? string.Empty
                : $"<p style=\"margin:22px 0;\"><a href=\"{Enc(buttonUrl)}\" " +
                  "style=\"background:#5c0a12;color:#ffffff;padding:11px 18px;border-radius:6px;text-decoration:none;font-weight:bold;\">" +
                  $"{Enc(buttonText)}</a></p>";

            return
                "<div style=\"font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;border:1px solid #ddd;border-radius:8px;overflow:hidden;\">" +
                $"<div style=\"background:#5c0a12;color:#ffffff;padding:16px 22px;font-size:18px;font-weight:bold;\">{Enc(heading)}</div>" +
                "<div style=\"padding:22px;color:#222;font-size:15px;\">" +
                $"<p style=\"margin:0 0 14px;\">Hello {Enc(greetingName)},</p>" +
                body + button +
                "<hr style=\"border:none;border-top:1px solid #eee;margin:22px 0 12px;\" />" +
                "<p style=\"margin:0;font-size:12px;color:#777;\">This is an automatic message from the TAMIU IRB Tracking System. Please do not reply to this email.</p>" +
                "</div></div>";
        }
    }
}
