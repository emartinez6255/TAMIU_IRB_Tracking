using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // IRB Reviewer use cases: Accept/Deny Review Assignment, View/Review Proposal, Review Proposal.
    // A reviewer only ever sees proposals they were assigned to and accepted. Anything else is a
    // 404, so reviewers can't tell which other proposals exist.
    [Authorize(Policy = IrbRoles.ReviewerPolicy)]
    public class ReviewerController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoNotificationService _notifications;
        private readonly MongoAuditService _audit;
        private readonly ILogger<ReviewerController> _logger;

        public ReviewerController(
            MongoProtocolService protocols,
            MongoNotificationService notifications,
            MongoAuditService audit,
            ILogger<ReviewerController> logger)
        {
            _protocols = protocols;
            _notifications = notifications;
            _audit = audit;
            _logger = logger;
        }

        private string CurrentUserId => IrbClaims.UserId(User);
        private string CurrentUserName => IrbClaims.UserName(User);

        // Contents of the review pop-up (site.js). Accepted assignments only.
        [HttpGet]
        public async Task<IActionResult> Details(string id)
        {
            var protocol = await _protocols.GetByIdAsync(id);
            if (protocol == null || !protocol.HasAcceptedReviewer(CurrentUserId))
                return NotFound();

            return DetailsPartial(protocol, message: null);
        }

        private IActionResult DetailsPartial(MongoProtocol protocol, string? message)
        {
            ViewData["Assignment"] = protocol.ReviewerEntry(CurrentUserId);
            ViewData["Message"] = message;
            return PartialView("_ProtocolDetails", protocol);
        }

        private ContentResult Rejected(string message) => new()
        {
            StatusCode = StatusCodes.Status422UnprocessableEntity,
            ContentType = "text/html",
            Content = $"<div class=\"alert alert-warning mb-0\" role=\"alert\">{HtmlEncoder.Default.Encode(message)}</div>"
        };

        // Accept or decline a pending assignment (buttons on the reviewer dashboard).
        // The admin who made the assignment, and any other admin monitoring the proposal, is notified.
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Respond(string protocolId, string decision)
        {
            bool accept = decision == "accept";
            if (!accept && decision != "decline") return BadRequest();

            var protocol = await _protocols.GetByIdAsync(protocolId);
            var pending = protocol?.ReviewerEntry(CurrentUserId);
            if (protocol == null || pending == null || pending.Status != ReviewerAssignmentStatuses.Pending)
                return NotFound();

            var updated = await _protocols.RespondToAssignmentAsync(protocol.Id!, CurrentUserId, CurrentUserName, accept);
            if (updated == null)
            {
                TempData["ReviewerError"] = "That assignment is no longer pending.";
                return RedirectToAction("Index", "Dashboard");
            }

            string verb = accept ? "accepted" : "declined";
            await _notifications.NotifyAsync(
                new[] { pending.AssignedByUserId }.Concat(protocol.MonitoredByUserIds),
                $"Review assignment {verb}",
                $"{CurrentUserName} {verb} the review assignment for protocol {protocol.ProtocolNumber}: {protocol.Title}." +
                (accept ? string.Empty : " A new reviewer is needed."),
                protocol);
            await _audit.LogAsync(User, accept ? AuditActions.AssignmentAccepted : AuditActions.AssignmentDeclined, protocol: protocol);

            _logger.LogInformation("Reviewer {Reviewer} {Verb} assignment for protocol {Number}",
                IrbClaims.UserEmail(User), verb, protocol.ProtocolNumber);

            TempData["ReviewerMessage"] = accept
                ? $"You accepted protocol {protocol.ProtocolNumber}. It's now in your assigned proposals."
                : $"You declined protocol {protocol.ProtocolNumber}. The ORSP office has been notified.";

            return RedirectToAction("Index", "Dashboard");
        }

        // Review Proposal: the reviewer moves the proposal to "Under review" or "Review completed".
        // "Accepted" and "Denied" are rejected here; only ORSP Admins can set those.
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UpdateStatus(string protocolId, string status, string? comments)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null || !protocol.HasAcceptedReviewer(CurrentUserId))
                return NotFound();

            if (!ProtocolStatuses.ReviewerCanSet.Contains(status))
                return Rejected("Reviewers can set the status to \"Under review\" or \"Review completed\" only. Accepting or denying a proposal is the ORSP office's decision.");

            if (protocol.IsDecided)
                return Rejected("This proposal already has a final decision and can't be changed.");

            if (protocol.CurrentStatus == status)
                return Rejected($"The proposal is already marked \"{status}\".");

            comments = string.IsNullOrWhiteSpace(comments) ? null : comments.Trim();
            if (comments is { Length: > 2000 })
                return Rejected("Comments are limited to 2,000 characters.");

            await _protocols.UpdateStatusAsync(protocol.Id!, status, CurrentUserId, CurrentUserName,
                comments ?? $"Status set to \"{status}\" by the assigned reviewer.");

            await _notifications.NotifyAsync(
                protocol.UserIdsWithAccess().Where(id => id != CurrentUserId),
                $"Protocol {protocol.ProtocolNumber} is now {status.ToLowerInvariant()}",
                $"The reviewer updated \"{protocol.Title}\" to {status}." +
                (status == ProtocolStatuses.ReviewCompleted ? " The ORSP office can now record a decision." : string.Empty),
                protocol);
            await _audit.LogAsync(User, AuditActions.StatusChanged, details: status, protocol: protocol);

            var updated = await _protocols.GetByIdAsync(protocol.Id!);
            return DetailsPartial(updated!, $"Status updated to \"{status}\". Everyone with access has been notified.");
        }
    }
}
