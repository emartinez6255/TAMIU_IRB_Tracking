using System.Security.Claims;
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
        private readonly ILogger<ProtocolsController> _logger;

        public ProtocolsController(MongoProtocolService protocols, ILogger<ProtocolsController> logger)
        {
            _protocols = protocols;
            _logger = logger;
        }

        // List of protocols the signed-in user has access to.
        public async Task<IActionResult> Index()
        {
            string userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
            var protocols = await _protocols.GetForUserAsync(userId);
            return View(protocols);
        }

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
