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

        private static readonly Dictionary<string, string> AllowedTypes = new(StringComparer.OrdinalIgnoreCase)
        {
            [".pdf"] = "application/pdf",
            [".doc"] = "application/msword",
            [".docx"] = "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        };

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

        // Returns an error message if the file is not allowed, otherwise null.
        // Checks the extension, the size and the first bytes of the file, so a renamed
        // .exe can't be uploaded as a .pdf.
        public static string? ValidateFile(IFormFile file)
        {
            string name = Path.GetFileName(file.FileName);
            string ext = Path.GetExtension(name);

            if (!AllowedTypes.ContainsKey(ext))
                return $"\"{name}\" is not a PDF, DOC or DOCX file.";

            if (file.Length > MaxFileBytes)
                return $"\"{name}\" is larger than {MaxFileBytes / (1024 * 1024)} MB.";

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

            return ok ? null : $"\"{name}\" does not look like a real {ext.TrimStart('.').ToUpperInvariant()} file.";
        }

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
                    string fileName = Path.GetFileName(file.FileName);
                    string contentType = AllowedTypes[Path.GetExtension(fileName)];

                    var options = new GridFSUploadOptions
                    {
                        Metadata = new BsonDocument
                        {
                            { "protocolId", ObjectId.Parse(protocol.Id) },
                            { "protocolNumber", protocol.ProtocolNumber },
                            { "category", category },
                            { "contentType", contentType },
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

        // Protocols where the user is the PI or a Co-PI, newest first.
        public Task<List<MongoProtocol>> GetForUserAsync(string userId) =>
            _protocols.Find(p => p.PIUserId == userId || p.CoPIUserIds.Contains(userId))
                      .SortByDescending(p => p.SubmissionDate)
                      .ToListAsync();

        // One protocol by its database id, or null. Callers must still check the user may see it.
        public async Task<MongoProtocol?> GetByIdAsync(string id)
        {
            if (!ObjectId.TryParse(id, out _)) return null;
            return await _protocols.Find(p => p.Id == id).FirstOrDefaultAsync();
        }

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

        // Every protocol (ORSP Admin view).
        public Task<List<MongoProtocol>> GetAllAsync() =>
            _protocols.Find(FilterDefinition<MongoProtocol>.Empty)
                      .SortByDescending(p => p.SubmissionDate)
                      .ToListAsync();

        // The protocol that owns a given file, or null.
        public async Task<MongoProtocol?> GetByFileIdAsync(string fileId) =>
            await _protocols.Find(p => p.Documents.Any(d => d.FileId == fileId))
                            .FirstOrDefaultAsync();

        public Task<GridFSDownloadStream> OpenFileAsync(string fileId) =>
            _files.OpenDownloadStreamAsync(ObjectId.Parse(fileId));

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
