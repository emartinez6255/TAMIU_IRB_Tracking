using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;
using MongoDB.Driver;
using MongoDB.Driver.GridFS;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    // Saves IRB proposals to MongoDB and their uploaded files to GridFS.
    //
    // What ends up in Atlas (database TAMIU_IRB):
    //   protocols              one document per proposal (form fields + list of its files)
    //   protocolFiles.files    one document per uploaded file (name, size, upload date, metadata)
    //   protocolFiles.chunks   the file contents, split into 255 KB pieces
    //   counters               keeps the next protocol number for each year
    public class MongoProtocolService
    {
        public const long MaxFileBytes = 25L * 1024 * 1024;          // 25 MB per file
        public const long MaxRequestBytes = 120L * 1024 * 1024;      // whole form

        // A .docx is a zip file. Anything that would expand past this is rejected (zip bomb).
        public const long MaxUnzippedBytes = 200L * 1024 * 1024;

        // The admin Search page never returns more than this many rows.
        public const int MaxSearchResults = 200;

        private static readonly Dictionary<string, string> AllowedTypes = new(StringComparer.OrdinalIgnoreCase)
        {
            [".pdf"] = "application/pdf",
            [".doc"] = "application/msword",
            [".docx"] = "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        };

        // PDF features that can run code or carry other files. A document using them is rejected.
        // Best effort: names hidden inside compressed object streams aren't visible to this check,
        // which is why uploads are also sent to ClamAV (see Security/ClamAvScanner.cs).
        private static readonly string[] PdfActiveContent = { "/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/RichMedia" };

        private readonly IMongoCollection<MongoProtocol> _protocols;
        private readonly IMongoCollection<Counter> _counters;
        private readonly GridFSBucket _files;

        public MongoProtocolService(MongoDbService mongoDbService)
        {
            var db = mongoDbService.Database;
            _protocols = db.GetCollection<MongoProtocol>("protocols");
            _counters = db.GetCollection<Counter>("counters");
            _files = new GridFSBucket(db, new GridFSBucketOptions { BucketName = "protocolFiles" });
        }

        // ---------- Upload checks ----------

        // Keeps just the file name (no folders, so "../../x.pdf" or "C:\x.pdf" can't reach the
        // file system or the response headers), replaces characters that are unsafe in headers
        // and on disk, and caps the length. The result is only ever used as display text.
        public static string SafeFileName(string? fileName)
        {
            string name = fileName ?? string.Empty;
            int cut = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
            if (cut >= 0) name = name[(cut + 1)..];

            var sb = new StringBuilder(name.Length);
            foreach (char c in name)
                sb.Append(char.IsControl(c) || "<>:\"/\\|?*".Contains(c) ? '_' : c);

            name = sb.ToString().Trim().TrimStart('.');

            if (name.Length > 150)
            {
                string ext = Path.GetExtension(name);
                name = name[..(150 - ext.Length)] + ext;
            }

            return string.IsNullOrWhiteSpace(name) ? "document" : name;
        }

        // Returns an error message if the file is not allowed, otherwise null.
        // Checks the extension, the size, the first bytes of the file (so a renamed .exe can't be
        // uploaded as a .pdf), and then looks inside PDFs and DOCX files for dangerous content.
        public static string? ValidateFile(IFormFile file)
        {
            string name = SafeFileName(file.FileName);
            string ext = Path.GetExtension(name);

            if (!AllowedTypes.ContainsKey(ext))
                return $"\"{name}\" is not a PDF, DOC or DOCX file.";

            if (file.Length > MaxFileBytes)
                return $"\"{name}\" is larger than {MaxFileBytes / (1024 * 1024)} MB.";

            if (file.Length == 0)
                return $"\"{name}\" is empty.";

            var header = new byte[8];
            using (var s = file.OpenReadStream())
            {
                int read = s.Read(header, 0, header.Length);
                if (read < 4) return $"\"{name}\" is empty or unreadable.";
            }

            bool ok = ext.ToLowerInvariant() switch
            {
                ".pdf" => header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46,  // %PDF
                ".docx" => header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04, // PK.. (zip)
                ".doc" => header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0,  // old Office format
                _ => false
            };

            if (!ok)
                return $"\"{name}\" does not look like a real {ext.TrimStart('.').ToUpperInvariant()} file.";

            // The first bytes only prove the container type, so look inside too.
            return ext.ToLowerInvariant() switch
            {
                ".pdf" => CheckPdf(file, name),
                ".docx" => CheckDocx(file, name),
                _ => null,   // .doc is a binary format we can't inspect further; the virus scan still covers it
            };
        }

        private static string? CheckPdf(IFormFile file, string name)
        {
            using var s = file.OpenReadStream();
            string? keyword = FindPdfKeyword(s);
            return keyword == null
                ? null
                : $"\"{name}\" contains active content ({keyword}) such as scripts, launch actions or embedded files. " +
                  "Please re-save it as a plain PDF (for example with Print to PDF) and upload it again.";
        }

        // Scans the whole file for the PDF names above. Reads in 64 KB blocks and keeps a small
        // tail from the previous block, so a name split across two blocks is still found.
        private static string? FindPdfKeyword(Stream stream)
        {
            byte[][] patterns = PdfActiveContent.Select(Encoding.ASCII.GetBytes).ToArray();
            int tail = patterns.Max(p => p.Length) + 1;
            var buffer = new byte[64 * 1024 + tail];
            int carry = 0;
            int read;

            while ((read = stream.Read(buffer, carry, buffer.Length - carry)) > 0)
            {
                int total = carry + read;
                var block = buffer.AsSpan(0, total);

                for (int i = 0; i < patterns.Length; i++)
                {
                    int start = 0;
                    while (start < total)
                    {
                        int found = block[start..].IndexOf(patterns[i]);
                        if (found < 0) break;

                        int end = start + found + patterns[i].Length;
                        // "/JS" must be a whole name, not the start of something like "/JSObject".
                        // A match right at the end of the block is checked again with the next block.
                        if (end < total && !IsPdfRegularChar(buffer[end]))
                            return PdfActiveContent[i];

                        start = end;
                    }
                }

                carry = Math.Min(tail, total);
                Array.Copy(buffer, total - carry, buffer, 0, carry);
            }

            return null;
        }

        // In PDF syntax a name ends at whitespace or a delimiter; everything else continues the name.
        private static bool IsPdfRegularChar(byte b) =>
            b is not (0x00 or 0x09 or 0x0A or 0x0C or 0x0D or 0x20) &&
            b is not ((byte)'(' or (byte)')' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or
                      (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%');

        private static string? CheckDocx(IFormFile file, string name)
        {
            try
            {
                using var raw = file.OpenReadStream();
                Stream s = raw;
                MemoryStream? copy = null;
                if (!raw.CanSeek)
                {
                    copy = new MemoryStream();
                    raw.CopyTo(copy);
                    copy.Position = 0;
                    s = copy;
                }

                using (copy)
                using (var zip = new ZipArchive(s, ZipArchiveMode.Read, leaveOpen: true))
                {
                    bool hasContentTypes = false, hasDocument = false;
                    long total = 0;

                    foreach (var entry in zip.Entries)
                    {
                        if (entry.FullName.Contains("..") || entry.FullName.StartsWith('/') || entry.FullName.Contains('\\'))
                            return $"\"{name}\" contains an unsafe path inside the file and was rejected.";

                        if (entry.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
                            return $"\"{name}\" contains macros. Save it without macros (as .docx, not .docm) and upload it again.";

                        if (entry.FullName == "[Content_Types].xml") hasContentTypes = true;
                        if (entry.FullName == "word/document.xml") hasDocument = true;

                        total += entry.Length;
                        if (total > MaxUnzippedBytes)
                            return $"\"{name}\" expands to more than {MaxUnzippedBytes / (1024 * 1024)} MB and was rejected.";
                    }

                    if (!hasContentTypes || !hasDocument)
                        return $"\"{name}\" is not a Word document.";
                }

                return null;
            }
            // A truncated or malformed zip can fail in several ways, not only InvalidDataException
            // (e.g. a tiny file throws ArgumentOutOfRangeException while seeking). All of them mean
            // the upload is unreadable, which must be a form error, not a crash.
            catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IOException or NotSupportedException)
            {
                return $"\"{name}\" is damaged or not a real DOCX file.";
            }
        }

        // ---------- PI: submit ----------

        // Uploads every file to GridFS, then saves the protocol document.
        // If anything fails, the files already uploaded are removed so nothing is left half-saved.
        public async Task<MongoProtocol> SubmitAsync(ProtocolSubmission form, string userId, string userName, string userEmail)
        {
            var now = DateTime.UtcNow;

            var protocol = new MongoProtocol
            {
                Id = ObjectId.GenerateNewId().ToString(),
                ProtocolNumber = await NextProtocolNumberAsync(now.Year),
                Title = form.Title.Trim(),
                Description = form.Description.Trim(),
                Department = form.Department.Trim(),
                ReviewType = string.IsNullOrWhiteSpace(form.ReviewType) ? null : form.ReviewType,
                StartDate = form.StartDate?.Date,
                EndDate = form.EndDate?.Date,
                ParticipantCount = form.ParticipantCount,
                Population = form.Population?.Trim(),
                VulnerableGroups = form.VulnerableGroups,
                PIUserId = userId,
                PIName = userName,
                PIEmail = userEmail,
                CurrentStatus = ProtocolStatuses.Submitted,
                SubmissionDate = now,
                LastUpdated = now,
            };

            protocol.StatusHistory.Add(new ProtocolStatusChange
            {
                Status = ProtocolStatuses.Submitted,
                ChangedByUserId = userId,
                ChangedByName = userName,
                ChangedDate = now,
                Comments = "Proposal submitted by PI."
            });

            var uploadedIds = new List<ObjectId>();
            try
            {
                foreach (var (category, file) in form.AllFiles())
                {
                    // The stored name is the cleaned-up one; the type comes from our own table,
                    // never from the browser's Content-Type.
                    string fileName = SafeFileName(file.FileName);
                    string contentType = AllowedTypes[Path.GetExtension(fileName)];

                    string sha256;
                    using (var hashStream = file.OpenReadStream())
                    {
                        sha256 = Convert.ToHexStringLower(await SHA256.HashDataAsync(hashStream));
                    }

                    var options = new GridFSUploadOptions
                    {
                        Metadata = new BsonDocument
                        {
                            { "protocolId", ObjectId.Parse(protocol.Id) },
                            { "protocolNumber", protocol.ProtocolNumber },
                            { "category", category },
                            { "contentType", contentType },
                            { "sha256", sha256 },
                            { "uploadedByUserId", userId },
                            { "uploadedByName", userName },
                        }
                    };

                    ObjectId fileId;
                    using (var stream = file.OpenReadStream())
                    {
                        fileId = await _files.UploadFromStreamAsync(fileName, stream, options);
                    }
                    uploadedIds.Add(fileId);

                    protocol.Documents.Add(new ProtocolFileRef
                    {
                        FileId = fileId.ToString(),
                        FileName = fileName,
                        Category = category,
                        ContentType = contentType,
                        Length = file.Length,
                        Sha256 = sha256,
                        UploadedByUserId = userId,
                        UploadedByName = userName,
                        UploadDate = now,
                    });
                }

                await _protocols.InsertOneAsync(protocol);
                return protocol;
            }
            catch
            {
                foreach (var id in uploadedIds)
                {
                    try { await _files.DeleteAsync(id); } catch { /* best effort cleanup */ }
                }
                throw;
            }
        }

        // ---------- Reading ----------

        // Protocols where the user is the PI or a Co-PI, newest first.
        public Task<List<MongoProtocol>> GetForUserAsync(string userId) =>
            _protocols.Find(p => p.PIUserId == userId || p.CoPIUserIds.Contains(userId))
                      .SortByDescending(p => p.SubmissionDate)
                      .ToListAsync();

        // Protocols an ORSP Admin is monitoring, most recently updated first.
        public Task<List<MongoProtocol>> GetMonitoredAsync(string adminUserId) =>
            _protocols.Find(p => p.MonitoredByUserIds.Contains(adminUserId))
                      .SortByDescending(p => p.LastUpdated)
                      .ToListAsync();

        // Protocols a reviewer has been assigned to (pending, accepted or declined), most recently updated first.
        public Task<List<MongoProtocol>> GetForReviewerAsync(string reviewerUserId) =>
            _protocols.Find(p => p.Reviewers.Any(r => r.ReviewerUserId == reviewerUserId))
                      .SortByDescending(p => p.LastUpdated)
                      .ToListAsync();

        // One protocol by its database id, or null. Callers must still check the user may see it.
        public async Task<MongoProtocol?> GetByIdAsync(string id)
        {
            if (!ObjectId.TryParse(id, out _)) return null;
            return await _protocols.Find(p => p.Id == id).FirstOrDefaultAsync();
        }

        // Every protocol (ORSP Admin view).
        public Task<List<MongoProtocol>> GetAllAsync() =>
            _protocols.Find(FilterDefinition<MongoProtocol>.Empty)
                      .SortByDescending(p => p.SubmissionDate)
                      .ToListAsync();

        // Admin "Search For a Proposal". Every filter is optional. The search text is escaped
        // before it goes into the regular expression, so it can't change the query.
        public Task<List<MongoProtocol>> SearchAsync(ProtocolSearch search, string adminUserId)
        {
            var fb = Builders<MongoProtocol>.Filter;
            var filters = new List<FilterDefinition<MongoProtocol>>();

            if (!string.IsNullOrWhiteSpace(search.Q))
            {
                string text = search.Q.Trim();
                if (text.Length > 100) text = text[..100];
                var rx = new BsonRegularExpression(Regex.Escape(text), "i");

                filters.Add(fb.Or(
                    fb.Regex(p => p.Title, rx),
                    fb.Regex(p => p.ProtocolNumber, rx),
                    fb.Regex(p => p.PIName, rx),
                    fb.Regex(p => p.PIEmail, rx),
                    fb.Regex(p => p.Department, rx),
                    fb.ElemMatch(p => p.Reviewers, Builders<ProtocolReviewer>.Filter.Regex(r => r.ReviewerName, rx))));
            }

            if (!string.IsNullOrEmpty(search.Status) && ProtocolStatuses.All.Contains(search.Status))
                filters.Add(fb.Eq(p => p.CurrentStatus, search.Status));

            if (!string.IsNullOrEmpty(search.ReviewType))
                filters.Add(fb.Eq(p => p.ReviewType, search.ReviewType));

            if (search.From.HasValue)
                filters.Add(fb.Gte(p => p.SubmissionDate, DateTime.SpecifyKind(search.From.Value.Date, DateTimeKind.Utc)));

            if (search.To.HasValue)
                filters.Add(fb.Lt(p => p.SubmissionDate, DateTime.SpecifyKind(search.To.Value.Date.AddDays(1), DateTimeKind.Utc)));

            if (search.MonitoredOnly)
                filters.Add(fb.AnyEq(p => p.MonitoredByUserIds, adminUserId));

            var filter = filters.Count == 0 ? fb.Empty : fb.And(filters);

            return _protocols.Find(filter)
                             .SortByDescending(p => p.SubmissionDate)
                             .Limit(MaxSearchResults)
                             .ToListAsync();
        }

        // The protocol that owns a given file, or null.
        public async Task<MongoProtocol?> GetByFileIdAsync(string fileId) =>
            await _protocols.Find(p => p.Documents.Any(d => d.FileId == fileId))
                            .FirstOrDefaultAsync();

        public Task<GridFSDownloadStream> OpenFileAsync(string fileId) =>
            _files.OpenDownloadStreamAsync(ObjectId.Parse(fileId));

        // ---------- PI: Co-PIs ----------

        // Gives a Co-PI access to a protocol. The filter includes the PI's id, so only the
        // protocol's own PI can add Co-PIs. Returns false if no such protocol belongs to that PI.
        public async Task<bool> AddCoPIAsync(string protocolId, string piUserId, string coPiUserId)
        {
            var result = await _protocols.UpdateOneAsync(
                p => p.Id == protocolId && p.PIUserId == piUserId,
                Builders<MongoProtocol>.Update
                    .AddToSet(p => p.CoPIUserIds, coPiUserId)
                    .Set(p => p.LastUpdated, DateTime.UtcNow));

            return result.MatchedCount == 1;
        }

        // ORSP Admin removes a Co-PI who was added by mistake.
        public async Task<bool> RemoveCoPIAsync(string protocolId, string coPiUserId)
        {
            var result = await _protocols.UpdateOneAsync(
                p => p.Id == protocolId,
                Builders<MongoProtocol>.Update
                    .Pull(p => p.CoPIUserIds, coPiUserId)
                    .Set(p => p.LastUpdated, DateTime.UtcNow));

            return result.MatchedCount == 1;
        }

        // ---------- ORSP Admin: monitor, assign, decide, feedback ----------

        public async Task<bool> SetMonitoringAsync(string protocolId, string adminUserId, bool monitor)
        {
            var update = monitor
                ? Builders<MongoProtocol>.Update.AddToSet(p => p.MonitoredByUserIds, adminUserId)
                : Builders<MongoProtocol>.Update.Pull(p => p.MonitoredByUserIds, adminUserId);

            var result = await _protocols.UpdateOneAsync(p => p.Id == protocolId, update);
            return result.MatchedCount == 1;
        }

        // Adds a pending review assignment. A reviewer who declined earlier can be assigned again
        // (the old declined entry is dropped first). Returns false if the reviewer is already on
        // the proposal or the proposal no longer exists.
        public async Task<bool> AssignReviewerAsync(MongoProtocol protocol, MongoUser reviewer, string adminUserId, string adminName)
        {
            var now = DateTime.UtcNow;
            string reviewerId = reviewer.Id!;

            await _protocols.UpdateOneAsync(
                p => p.Id == protocol.Id,
                Builders<MongoProtocol>.Update.PullFilter(p => p.Reviewers,
                    r => r.ReviewerUserId == reviewerId && r.Status == ReviewerAssignmentStatuses.Declined));

            var entry = new ProtocolReviewer
            {
                ReviewerUserId = reviewerId,
                ReviewerName = reviewer.FullName,
                ReviewerEmail = reviewer.Email,
                Status = ReviewerAssignmentStatuses.Pending,
                AssignedByUserId = adminUserId,
                AssignedByName = adminName,
                AssignedDate = now,
            };

            var update = Builders<MongoProtocol>.Update
                .Push(p => p.Reviewers, entry)
                .Set(p => p.LastUpdated, now);

            // The first assignment moves a freshly submitted proposal to "Reviewer assigned".
            if (protocol.CurrentStatus == ProtocolStatuses.Submitted)
            {
                update = update
                    .Set(p => p.CurrentStatus, ProtocolStatuses.ReviewerAssigned)
                    .Push(p => p.StatusHistory, new ProtocolStatusChange
                    {
                        Status = ProtocolStatuses.ReviewerAssigned,
                        ChangedByUserId = adminUserId,
                        ChangedByName = adminName,
                        ChangedDate = now,
                        Comments = "An IRB reviewer has been asked to review this proposal."
                    });
            }

            var result = await _protocols.UpdateOneAsync(
                p => p.Id == protocol.Id && !p.Reviewers.Any(r => r.ReviewerUserId == reviewerId),
                update);

            return result.MatchedCount == 1;
        }

        // The reviewer accepts or declines a pending assignment. Returns the updated protocol,
        // or null when this reviewer has no pending assignment on it.
        public async Task<MongoProtocol?> RespondToAssignmentAsync(string protocolId, string reviewerUserId, string reviewerName, bool accept)
        {
            var now = DateTime.UtcNow;
            var fb = Builders<MongoProtocol>.Filter;

            var filter = fb.Eq(p => p.Id, protocolId)
                       & fb.ElemMatch(p => p.Reviewers,
                            r => r.ReviewerUserId == reviewerUserId && r.Status == ReviewerAssignmentStatuses.Pending);

            // "Reviewers.$" updates only the array element matched by the filter above.
            var update = Builders<MongoProtocol>.Update
                .Set("Reviewers.$.Status", accept ? ReviewerAssignmentStatuses.Accepted : ReviewerAssignmentStatuses.Declined)
                .Set("Reviewers.$.RespondedDate", now)
                .Set(p => p.LastUpdated, now);

            var updated = await _protocols.FindOneAndUpdateAsync(filter, update,
                new FindOneAndUpdateOptions<MongoProtocol> { ReturnDocument = ReturnDocument.After });

            if (updated == null) return null;

            // Nobody left to review it: back to "Submitted" so the admin sees it needs a reviewer again.
            if (!accept && updated.CurrentStatus == ProtocolStatuses.ReviewerAssigned && !updated.ActiveReviewers().Any())
            {
                await UpdateStatusAsync(updated.Id!, ProtocolStatuses.Submitted, reviewerUserId, reviewerName,
                    $"{reviewerName} declined the review assignment. A new reviewer is needed.");
                updated = await GetByIdAsync(updated.Id!);
            }

            // Accepting starts the review. Only from "Reviewer assigned", so a later status
            // (e.g. a second reviewer accepting after "Review completed") is never overwritten.
            if (accept && updated.CurrentStatus == ProtocolStatuses.ReviewerAssigned)
            {
                await UpdateStatusAsync(updated.Id!, ProtocolStatuses.UnderReview, reviewerUserId, reviewerName,
                    $"{reviewerName} accepted the review assignment.");
                updated = await GetByIdAsync(updated.Id!);
            }

            return updated;
        }

        // Changes the status and records it in the history. Callers decide who may set which
        // status (see ProtocolStatuses.ReviewerCanSet / AdminCanSet).
        public async Task<bool> UpdateStatusAsync(string protocolId, string newStatus, string byUserId, string byName, string? comments)
        {
            var now = DateTime.UtcNow;

            var result = await _protocols.UpdateOneAsync(
                p => p.Id == protocolId,
                Builders<MongoProtocol>.Update
                    .Set(p => p.CurrentStatus, newStatus)
                    .Set(p => p.LastUpdated, now)
                    .Push(p => p.StatusHistory, new ProtocolStatusChange
                    {
                        Status = newStatus,
                        ChangedByUserId = byUserId,
                        ChangedByName = byName,
                        ChangedDate = now,
                        Comments = comments
                    }));

            return result.MatchedCount == 1;
        }

        public async Task<bool> AddFeedbackAsync(string protocolId, ProtocolFeedback feedback)
        {
            var result = await _protocols.UpdateOneAsync(
                p => p.Id == protocolId,
                Builders<MongoProtocol>.Update
                    .Push(p => p.Feedback, feedback)
                    .Set(p => p.LastUpdated, DateTime.UtcNow));

            return result.MatchedCount == 1;
        }

        // Atomically hands out 2026-001, 2026-002, ... so two PIs submitting at the
        // same moment never get the same number.
        private async Task<string> NextProtocolNumberAsync(int year)
        {
            string key = $"protocol-{year}";
            var counter = await _counters.FindOneAndUpdateAsync(
                c => c.Id == key,
                Builders<Counter>.Update.Inc(c => c.Seq, 1),
                new FindOneAndUpdateOptions<Counter>
                {
                    IsUpsert = true,
                    ReturnDocument = ReturnDocument.After
                });

            return $"{year}-{counter.Seq:D3}";
        }

        private class Counter
        {
            [BsonId]
            public string Id { get; set; } = string.Empty;
            public int Seq { get; set; }
        }
    }
}
