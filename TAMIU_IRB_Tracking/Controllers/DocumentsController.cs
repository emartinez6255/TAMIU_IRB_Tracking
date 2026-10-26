using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // Serves uploaded files out of GridFS. Requires login (the app's fallback policy),
    // and only lets these people download a file:
    //   - the protocol's PI or a Co-PI on it
    //   - ORSP Admins
    //   - IRB Reviewers who were assigned to the protocol and accepted the assignment
    // Everyone else gets 404 (not 403), so file ids can't be used to find out what exists.
    // Every download is written to the audit log.
    public class DocumentsController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoAuditService _audit;

        public DocumentsController(MongoProtocolService protocols, MongoAuditService audit)
        {
            _protocols = protocols;
            _audit = audit;
        }

        [HttpGet]
        public async Task<IActionResult> Download(string id)
        {
            if (!ObjectId.TryParse(id, out _))
                return NotFound();

            var protocol = await _protocols.GetByFileIdAsync(id);
            if (protocol == null)
                return NotFound();

            string userId = IrbClaims.UserId(User);
            bool isOwner = protocol.IsOwnedBy(userId);
            bool isAdmin = IrbRoles.IsInAnyRole(User, IrbRoles.Admin);
            bool isAssignedReviewer = IrbRoles.IsInAnyRole(User, IrbRoles.Reviewer) && protocol.HasAcceptedReviewer(userId);

            if (!isOwner && !isAdmin && !isAssignedReviewer)
                return NotFound();

            var doc = protocol.Documents.First(d => d.FileId == id);
            var stream = await _protocols.OpenFileAsync(id);

            await _audit.LogAsync(User, AuditActions.FileDownloaded, details: doc.FileName, protocol: protocol);

            // Browsers must not cache IRB documents on shared computers. X-Content-Type-Options
            // (set for every response in Program.cs) stops them from guessing a different type.
            Response.Headers.CacheControl = "private, no-store";

            // File() sends it as an attachment (download, never rendered inline) and
            // disposes the stream when the response is finished.
            return File(stream, doc.ContentType, doc.FileName);
        }
    }
}
