using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Helpers;
using TAMIU_IRB_Tracking.Models;
using TAMIU_IRB_Tracking.Security;

namespace TAMIU_IRB_Tracking.Controllers
{
    // PIs and Co-PIs only. When loading data, only return protocols the signed-in user
    // is the PI or a Co-PI on. Never trust a protocol ID from the browser without checking that.
    [Authorize(Policy = IrbRoles.ResearcherPolicy)]
    public class ProtocolsController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoUserService _users;
        private readonly MongoNotificationService _notifications;
        private readonly MongoAuditService _audit;
        private readonly ClamAvScanner _scanner;
        private readonly ILogger<ProtocolsController> _logger;

        public ProtocolsController(
            MongoProtocolService protocols,
            MongoUserService users,
            MongoNotificationService notifications,
            MongoAuditService audit,
            ClamAvScanner scanner,
            ILogger<ProtocolsController> logger)
        {
            _protocols = protocols;
            _users = users;
            _notifications = notifications;
            _audit = audit;
            _scanner = scanner;
            _logger = logger;
        }

        private string CurrentUserId => IrbClaims.UserId(User);

        // List of protocols the signed-in user has access to.
        public async Task<IActionResult> Index()
        {
            var protocols = await _protocols.GetForUserAsync(CurrentUserId);
            return View(protocols);
        }

        // Contents of the View Submission / Check Status pop-up, loaded by site.js.
        // Returns 404 (not 403) for proposals the user isn't on, so it doesn't reveal they exist.
        [HttpGet]
        public async Task<IActionResult> Details(string id)
        {
            var protocol = await _protocols.GetByIdAsync(id);

            if (protocol == null || !protocol.IsOwnedBy(CurrentUserId))
                return NotFound();

            return await DetailsPartialAsync(protocol, message: null);
        }

        // message is shown in the Co-PI section; notice at the top of the pop-up.
        private async Task<IActionResult> DetailsPartialAsync(MongoProtocol protocol, string? message, string? notice = null)
        {
            ViewData["IsPI"] = protocol.PIUserId == CurrentUserId;
            ViewData["CoPIs"] = await _users.GetUsersByIdsAsync(protocol.CoPIUserIds);
            ViewData["CoPIMessage"] = message;
            ViewData["Notice"] = notice;
            return PartialView("_SubmissionDetails", protocol);
        }

        // ---------- Revise and resubmit (PI only) ----------
        // After ORSP requests revisions, the PI uploads revised files (optional) and a response
        // (required) from the submission pop-up. Same upload checks as a new submission.
        [HttpPost]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("uploads")]
        [RequestSizeLimit(MongoProtocolService.MaxRequestBytes)]
        [RequestFormLimits(MultipartBodyLengthLimit = MongoProtocolService.MaxRequestBytes)]
        public async Task<IActionResult> Resubmit(ResubmissionForm form)
        {
            var protocol = await _protocols.GetByIdAsync(form.ProtocolId);
            if (protocol == null || protocol.PIUserId != CurrentUserId)
                return NotFound();

            if (protocol.CurrentStatus != ProtocolStatuses.RevisionsRequested || protocol.OpenRevision() == null)
                return CoPIProblem("This proposal isn't waiting for revisions.");

            string response = (form.Response ?? string.Empty).Trim();
            if (response.Length == 0)
                return CoPIProblem("Write a response explaining what you changed.");
            if (response.Length > 5000)
                return CoPIProblem("The response is limited to 5,000 characters.");

            var files = form.AllFiles().Select(f => f.File).ToList();
            foreach (var file in files)
            {
                string? error = MongoProtocolService.ValidateFile(file);
                if (error != null) ModelState.AddModelError(string.Empty, error);
            }
            if (ModelState.IsValid)
                await ScanFilesAsync(files);
            if (!ModelState.IsValid)
                return CoPIProblem(string.Join(" ", ModelState.Values.SelectMany(v => v.Errors).Select(e => e.ErrorMessage)));

            MongoProtocol? updated;
            try
            {
                updated = await _protocols.ResubmitAsync(protocol, form, CurrentUserId, IrbClaims.UserName(User));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Resubmitting protocol {Number} failed", protocol.ProtocolNumber);
                return CoPIProblem("Your revision could not be saved. Check your connection to the database and try again.");
            }

            if (updated == null)
                return CoPIProblem("This proposal isn't waiting for revisions anymore. Close the pop-up and open it again.");

            int round = updated.CurrentRound();
            await _notifications.NotifyAsync(
                updated.UserIdsWithAccess().Where(id => id != CurrentUserId),
                $"Protocol {updated.ProtocolNumber} resubmitted",
                $"The PI resubmitted \"{updated.Title}\" (revision {round}) with {files.Count} new file(s). It is now {updated.CurrentStatus.ToLowerInvariant()}.",
                updated);
            await _audit.LogAsync(User, AuditActions.ProtocolResubmitted, details: $"revision {round}, {files.Count} file(s)", protocol: updated);

            return await DetailsPartialAsync(updated, message: null,
                notice: $"Revision {round} submitted. ORSP and the reviewer have been notified.");
        }

        // ---------- Add a Co-PI (PI only) ----------
        // Step 1: the PI enters the Co-PI's exact email; we show the matching account to confirm.
        // Step 2: the PI confirms; the Co-PI gets access to the protocol and a notification.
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
                candidate.Email, protocol.ProtocolNumber, IrbClaims.UserEmail(User));

            // Add a Co-PI, step 7: the Co-PI is notified and now has access.
            await _notifications.NotifyAsync(candidate.Id!, "You were added to a proposal",
                $"{IrbClaims.UserName(User)} added you as a Co-PI on protocol {protocol.ProtocolNumber}: {protocol.Title}.", protocol);
            await _audit.LogAsync(User, AuditActions.CoPIAdded, details: candidate.Email, protocol: protocol, targetUserId: candidate.Id);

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

        private static ContentResult CoPIProblem(string message) => PopupResults.Problem(message);

        // "Submit Proposal" page (PI only).
        [HttpGet]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        public IActionResult Create()
        {
            return View(new ProtocolSubmission { SubmissionKey = Guid.NewGuid().ToString("N") });
        }

        // Saves the proposal to MongoDB and the uploaded files to GridFS.
        //
        // Upload safety, in order:
        //   1. only PIs, with a valid anti-forgery token, at most 20 submissions per hour (rate limit)
        //   2. request and per-file size limits, enforced while the upload streams in
        //   3. ValidateFile: extension, real file signature, and a look inside PDFs/DOCX for scripts, macros, zip bombs
        //   4. virus scan with ClamAV (Security/ClamAvScanner.cs)
        //   5. stored in GridFS under a random id with a SHA-256 hash, never on disk or in wwwroot,
        //      so they can only be downloaded through DocumentsController, which checks who is asking.
        [HttpPost]
        [Authorize(Policy = IrbRoles.PIPolicy)]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("uploads")]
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

            if (ModelState.IsValid)
                await ScanFilesAsync(form.AllFiles().Select(f => f.File));

            // Only our own random ids are accepted; anything else just isn't de-duplicated.
            if (form.SubmissionKey != null && !Guid.TryParseExact(form.SubmissionKey, "N", out _))
                form.SubmissionKey = null;

            if (!ModelState.IsValid)
            {
                form.SubmissionKey ??= Guid.NewGuid().ToString("N");
                return View(form);
            }

            string userId = CurrentUserId;
            string userName = IrbClaims.UserName(User);
            string userEmail = IrbClaims.UserEmail(User);

            try
            {
                var saved = await _protocols.SubmitAsync(form, userId, userName, userEmail);

                _logger.LogInformation("Protocol {Number} saved with {Count} file(s) by {User}",
                    saved.ProtocolNumber, saved.Documents.Count, userEmail);
                await _audit.LogAsync(User, AuditActions.ProtocolSubmitted, details: $"{saved.Documents.Count} file(s)", protocol: saved);

                // Submission confirmation for the PI (emailed by EmailAlertService like every notification).
                await _notifications.NotifyAsync(userId, "Proposal submitted",
                    $"Your proposal \"{saved.Title}\" was submitted as protocol {saved.ProtocolNumber} with " +
                    $"{saved.Documents.Count} file(s). The ORSP office will review it and assign a reviewer.", saved);

                TempData["SubmittedNumber"] = saved.ProtocolNumber;
                TempData["SubmittedFileCount"] = saved.Documents.Count.ToString();
                return RedirectToAction(nameof(Index));
            }
            catch (DuplicateSubmissionException dup)
            {
                // Sent twice (double-click or a repeated Submit): show the proposal that was saved.
                _logger.LogInformation("Repeated submission of protocol {Number} ignored", dup.Existing.ProtocolNumber);
                TempData["SubmittedNumber"] = dup.Existing.ProtocolNumber;
                TempData["SubmittedFileCount"] = dup.Existing.Documents.Count.ToString();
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

        // Sends every file to ClamAV. An infected file fails the form. If the scanner can't be
        // reached, ClamAV:Required decides whether the upload is refused or accepted with a warning.
        private async Task ScanFilesAsync(IEnumerable<IFormFile> files)
        {
            foreach (var file in files)
            {
                string name = MongoProtocolService.SafeFileName(file.FileName);

                ScanResult result;
                using (var stream = file.OpenReadStream())
                {
                    result = await _scanner.ScanAsync(stream, HttpContext.RequestAborted);
                }

                switch (result.Verdict)
                {
                    case ScanVerdict.Infected:
                        ModelState.AddModelError(string.Empty, $"\"{name}\" was rejected by the virus scanner and was not saved.");
                        _logger.LogWarning("Upload {File} by {User} rejected by ClamAV: {Detail}", name, IrbClaims.UserEmail(User), result.Detail);
                        await _audit.LogAsync(User, AuditActions.UploadRejected, details: $"{name}: {result.Detail}");
                        break;

                    case ScanVerdict.Unavailable when _scanner.Required:
                        ModelState.AddModelError(string.Empty,
                            "Uploaded files can't be checked for viruses right now, so your proposal was not saved. Please try again in a few minutes.");
                        return;

                    case ScanVerdict.Unavailable:
                        _logger.LogWarning("Upload {File} by {User} accepted without a virus scan: {Detail}", name, IrbClaims.UserEmail(User), result.Detail);
                        break;
                }
            }
        }
    }
}
