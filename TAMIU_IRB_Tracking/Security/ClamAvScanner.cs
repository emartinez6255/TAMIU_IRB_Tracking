using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;

namespace TAMIU_IRB_Tracking.Security
{
    public enum ScanVerdict
    {
        Clean,
        Infected,
        // The scanner isn't configured or couldn't be reached. Whether the upload is still
        // accepted depends on ClamAV:Required (see below).
        Unavailable
    }

    public record ScanResult(ScanVerdict Verdict, string? Detail);

    // Sends an uploaded file to a ClamAV daemon (clamd) and returns its verdict, using clamd's
    // INSTREAM command over TCP, so no extra NuGet package is needed.
    //
    // Configure it in appsettings.json or user secrets:
    //   "ClamAV": { "Host": "localhost", "Port": 3310, "Required": false }
    //
    //   Host     empty -> scanning is skipped and a warning is logged on each upload.
    //   Required true  -> uploads are rejected while clamd can't be reached (safest for production).
    //            false -> uploads are accepted unscanned, with a warning in the log (handy in development).
    //
    // Run clamd locally with Docker:  docker run -d --name clamav -p 3310:3310 clamav/clamav
    // clamd's default StreamMaxLength is 25 MB, the same as MaxFileBytes; raise both together.
    public class ClamAvScanner
    {
        private readonly string? _host;
        private readonly int _port;
        private readonly ILogger<ClamAvScanner> _logger;

        public ClamAvScanner(IConfiguration configuration, ILogger<ClamAvScanner> logger)
        {
            _host = configuration["ClamAV:Host"];
            _port = int.TryParse(configuration["ClamAV:Port"], out int port) ? port : 3310;
            Required = bool.TryParse(configuration["ClamAV:Required"], out bool required) && required;
            _logger = logger;
        }

        public bool Enabled => !string.IsNullOrWhiteSpace(_host);
        public bool Required { get; }

        public async Task<ScanResult> ScanAsync(Stream content, CancellationToken cancellationToken = default)
        {
            if (!Enabled)
            {
                _logger.LogWarning("ClamAV is not configured (ClamAV:Host is empty); the upload was not virus scanned.");
                return new ScanResult(ScanVerdict.Unavailable, "Virus scanning is not configured.");
            }

            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(90));
                var token = timeout.Token;

                using var client = new TcpClient();
                await client.ConnectAsync(_host!, _port, token);
                using var network = client.GetStream();

                // Protocol: "zINSTREAM\0", then chunks of <4-byte big-endian length><bytes>,
                // ended by a zero-length chunk. clamd answers "stream: OK" or "stream: <name> FOUND".
                await network.WriteAsync(Encoding.ASCII.GetBytes("zINSTREAM\0"), token);

                var buffer = new byte[64 * 1024];
                var length = new byte[4];
                int read;
                while ((read = await content.ReadAsync(buffer, token)) > 0)
                {
                    BinaryPrimitives.WriteInt32BigEndian(length, read);
                    await network.WriteAsync(length, token);
                    await network.WriteAsync(buffer.AsMemory(0, read), token);
                }
                BinaryPrimitives.WriteInt32BigEndian(length, 0);
                await network.WriteAsync(length, token);
                await network.FlushAsync(token);

                using var replyBytes = new MemoryStream();
                while ((read = await network.ReadAsync(buffer, token)) > 0)
                {
                    replyBytes.Write(buffer, 0, read);
                    if (replyBytes.Length > 4096) break;
                }

                string reply = Encoding.ASCII.GetString(replyBytes.ToArray()).Trim('\0', '\n', '\r', ' ');

                if (reply.EndsWith("OK", StringComparison.Ordinal))
                    return new ScanResult(ScanVerdict.Clean, reply);

                if (reply.EndsWith("FOUND", StringComparison.Ordinal))
                {
                    _logger.LogWarning("ClamAV rejected an upload: {Reply}", reply);
                    return new ScanResult(ScanVerdict.Infected, reply);
                }

                _logger.LogError("Unexpected reply from ClamAV: {Reply}", reply);
                return new ScanResult(ScanVerdict.Unavailable, reply);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                _logger.LogError(ex, "Could not scan an upload with ClamAV at {Host}:{Port}", _host, _port);
                return new ScanResult(ScanVerdict.Unavailable, ex.Message);
            }
        }
    }
}
