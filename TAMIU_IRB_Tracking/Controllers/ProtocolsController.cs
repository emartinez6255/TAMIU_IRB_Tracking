using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // PIs and Co-PIs only. When loading data, only return protocols the signed-in user
    // is the PI or a Co-PI on. Never trust a protocol ID from the browser without checking that.
    [Authorize(Policy = IrbRoles.ResearcherPolicy)]
    public class ProtocolsController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoUserService _users;
        private readonly ILogger<ProtocolsController> _logger;

        public ProtocolsController(MongoProtocolService protocols, MongoUserService users, ILogger<ProtocolsController> logger)
        {
            _protocols = protocols;
            _users = users;
            _logger = logger;
        }

        private string CurrentUserId => User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;

        // List of protocols the signed-in user has access to.
        public async Task<IActionResult> Index()
        {
            string userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
            var protocols = await _protocols.GetForUserAsync(userId);
            return View(protocols);
        }

        // Contents of the View Submission / Check Status pop-up, loaded by site.js.
        // Returns 404 (not 403) for proposals the user isn't on, so it doesn't reveal they exist.
        [HttpGet]
        public async Task<IActionResult> Details(string id)
        {
            var protocol = await _protocols.GetByIdAsync(id);
            string userId = CurrentUserId;

            if (protocol == null || (protocol.PIUserId != userId && !protocol.CoPIUserIds.Contains(userId)))
                return NotFound();

            return await DetailsPartialAsync(protocol, message: null);
        }

        private async Task<IActionResult> DetailsPartialAsync(MongoProtocol protocol, string? message)
        {
            ViewData["IsPI"] = protocol.PIUserId == CurrentUserId;
            ViewData["CoPIs"] = await _users.GetUsersByIdsAsync(protocol.CoPIUserIds);
            ViewData["CoPIMessage"] = message;
            return PartialView("_SubmissionDetails", protocol);
        }

        // ---------- Add a Co-PI (PI only) ----------
        // Step 1: the PI enters the Co-PI's exact email; we show the matching account to confirm.
        // Step 2: the PI confirms; the Co-PI gets access to the protocol.
        // Both steps check everything again on the server.

        [HttpPost]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> FindCoPI(string protocolId, string email)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null || protocol.PIUserId != CurrentUserId)
                return NotFound();

            var candidate = string.IsNullOrWhiteSpace(email) ? null : await _users.GetUserByEmailAsync(email);
            string? problem = CheckCoPICandidate(protocol, candidate);
            if (problem != null)
                return CoPIProblem(problem);

            ViewData["ProtocolId"] = protocol.Id;
            return PartialView("_CoPIConfirm", candidate);
        }

        [HttpPost]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> AddCoPI(string protocolId, string coPiUserId)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null || protocol.PIUserId != CurrentUserId)
                return NotFound();

            var candidate = await _users.GetUserByIdAsync(coPiUserId);
            string? problem = CheckCoPICandidate(protocol, candidate);
            if (problem != null)
                return CoPIProblem(problem);

            if (!await _protocols.AddCoPIAsync(protocol.Id!, CurrentUserId, candidate!.Id!))
                return NotFound();

            _logger.LogInformation("Co-PI {CoPI} added to protocol {Number} by {PI}",
                candidate.Email, protocol.ProtocolNumber, User.FindFirstValue(ClaimTypes.Email));

            var updated = await _protocols.GetByIdAsync(protocol.Id!);
            return await DetailsPartialAsync(updated!, $"{candidate.FirstName} {candidate.LastName} was added as a Co-PI.");
        }

        // Returns a message explaining why this account can't be added, or null if it can.
        // Unknown, inactive and non-researcher accounts get the same message, so the form
        // can't be used to find out who has an account or what role they have.
        private static string? CheckCoPICandidate(MongoProtocol protocol, MongoUser? candidate)
        {
            if (candidate?.Id == null || !candidate.IsActive ||
                IrbRoles.Normalize(candidate.Role) is not (IrbRoles.PI or IrbRoles.CoPI))
                return "No active researcher account uses that email. Ask your Co-PI to create an account first, then try again.";

            if (candidate.Id == protocol.PIUserId)
                return "That's your own account. You're already the PI on this proposal.";

            if (protocol.CoPIUserIds.Contains(candidate.Id))
                return $"{candidate.FirstName} {candidate.LastName} is already a Co-PI on this proposal.";

            return null;
        }

        private ContentResult CoPIProblem(string message) => new()
        {
            StatusCode = StatusCodes.Status422UnprocessableEntity,
            ContentType = "text/html",
            Content = $"<div class=\"alert alert-warning mb-0\" role=\"alert\">{HtmlEncoder.Default.Encode(message)}</div>"
        };

        // "Submit Proposal" page (PI only).
        [HttpGet]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        public IActionResult Create()
        {
            return View(new ProtocolSubmission());
        }

        // Saves the proposal to MongoDB and the uploaded files to GridFS.
        // Files are never written to wwwroot, so they can only be downloaded through
        // DocumentsController, which checks who is asking.
        [HttpPost]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        [ValidateAntiForgeryToken]
        [RequestSizeLimit(MongoProtocolService.MaxRequestBytes)]
        [RequestFormLimits(MultipartBodyLengthLimit = MongoProtocolService.MaxRequestBytes)]
        public async Task<IActionResult> Create(ProtocolSubmission form)
        {
            if (form.ProtocolFile == null || form.ProtocolFile.Length == 0)
                ModelState.AddModelError(nameof(form.ProtocolFile), "Please attach the protocol narrative.");

            if (!form.ConsentFiles.Any(f => f.Length > 0))
                ModelState.AddModelError(nameof(form.ConsentFiles), "Please attach at least one informed consent form.");

            if (form.StartDate.HasValue && form.EndDate.HasValue && form.EndDate < form.StartDate)
                ModelState.AddModelError(nameof(form.EndDate), "End date can't be before the start date.");

            foreach (var (_, file) in form.AllFiles())
            {
                string? error = MongoProtocolService.ValidateFile(file);
                if (error != null) ModelState.AddModelError(string.Empty, error);
            }

            if (!ModelState.IsValid)
            {
                return View(form);
            }

            string userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
            string userName = User.FindFirstValue(ClaimTypes.Name) ?? string.Empty;
            string userEmail = User.FindFirstValue(ClaimTypes.Email) ?? string.Empty;

            try
            {
                var saved = await _protocols.SubmitAsync(form, userId, userName, userEmail);

                _logger.LogInformation("Protocol {Number} saved with {Count} file(s) by {User}",
                    saved.ProtocolNumber, saved.Documents.Count, userEmail);

                TempData["SubmittedNumber"] = saved.ProtocolNumber;
                TempData["SubmittedFileCount"] = saved.Documents.Count.ToString();
                return RedirectToAction(nameof(Index));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Saving protocol for {User} failed", userEmail);
                ModelState.AddModelError(string.Empty,
                    "Your proposal could not be saved. Check your connection to the database and try again.");
                return View(form);
            }
        }
    }
}
