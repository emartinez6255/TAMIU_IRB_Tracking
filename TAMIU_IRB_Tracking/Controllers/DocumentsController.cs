using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;

namespace TAMIU_IRB_Tracking.Controllers
{
    // Serves uploaded files out of GridFS. Requires login (the app's fallback policy),
    // and only lets these people download a file:
    //   - the protocol's PI or a Co-PI on it
    //   - ORSP Admins
    //   - Reviewers (TODO: limit to reviewers assigned to the protocol once assignments exist)
    public class DocumentsController : Controller
    {
        private readonly MongoProtocolService _protocols;

        public DocumentsController(MongoProtocolService protocols)
        {
            _protocols = protocols;
        }

        [HttpGet]
        public async Task<IActionResult> Download(string id)
        {
            if (!ObjectId.TryParse(id, out _))
                return NotFound();

            var protocol = await _protocols.GetByFileIdAsync(id);
            if (protocol == null)
                return NotFound();

            string userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
            bool isOwner = protocol.PIUserId == userId || protocol.CoPIUserIds.Contains(userId);
            bool isStaff = IrbRoles.IsInAnyRole(User, IrbRoles.Admin, IrbRoles.Reviewer);

            if (!isOwner && !isStaff)
                return Forbid();

            var doc = protocol.Documents.First(d => d.FileId == id);
            var stream = await _protocols.OpenFileAsync(id);

            // File() disposes the stream when the response is finished.
            return File(stream, doc.ContentType, doc.FileName);
        }
    }
}
