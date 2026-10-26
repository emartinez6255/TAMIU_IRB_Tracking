using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // ORSP Admin use cases: Monitor Proposal, Assign Reviewer, Accept/Deny, Provide Feedback,
    // remove a wrongly added Co-PI, and verify/remove accounts (Create Account step 4).
    //
    // Every action is checked on the server: the admin policy on the class, the anti-forgery
    // token on each POST, and the "monitored" rule from the use cases (an admin has to add a
    // proposal to their monitored list before they can act on it).
    [Authorize(Policy = IrbRoles.AdminPolicy)]
    public class AdminController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoUserService _users;
        private readonly MongoNotificationService _notifications;
        private readonly MongoAuditService _audit;
        private readonly ILogger<AdminController> _logger;

        public AdminController(
            MongoProtocolService protocols,
            MongoUserService users,
            MongoNotificationService notifications,
            MongoAuditService audit,
            ILogger<AdminController> logger)
        {
            _protocols = protocols;
            _users = users;
            _notifications = notifications;
            _audit = audit;
            _logger = logger;
        }

        private string CurrentUserId => IrbClaims.UserId(User);
        private string CurrentUserName => IrbClaims.UserName(User);

        // ---------- Proposal pop-up ----------

        // Contents of the admin pop-up, opened from Search results and the Monitored list (site.js).
        [HttpGet]
        public async Task<IActionResult> Details(string id)
        {
            var protocol = await _protocols.GetByIdAsync(id);
            if (protocol == null) return NotFound();

            return await DetailsPartialAsync(protocol, message: null);
        }

        private async Task<IActionResult> DetailsPartialAsync(MongoProtocol protocol, string? message)
        {
            ViewData["CoPIs"] = await _users.GetUsersByIdsAsync(protocol.CoPIUserIds);
            ViewData["IsMonitored"] = protocol.IsMonitoredBy(CurrentUserId);
            ViewData["Message"] = message;
            return PartialView("_ProtocolDetails", protocol);
        }

        // Reloads the protocol and re-renders the pop-up after a change, with a confirmation message.
        private async Task<IActionResult> RefreshAsync(string protocolId, string message)
        {
            var updated = await _protocols.GetByIdAsync(protocolId);
            if (updated == null) return NotFound();
            return await DetailsPartialAsync(updated, message);
        }

        // 422 + a short message, shown by site.js next to the form that was submitted.
        private ContentResult Rejected(string message) => new()
        {
            StatusCode = StatusCodes.Status422UnprocessableEntity,
            ContentType = "text/html",
            Content = $"<div class=\"alert alert-warning mb-0\" role=\"alert\">{HtmlEncoder.Default.Encode(message)}</div>"
        };

        // Monitor Proposal / Stop monitoring (Search use case, step 8).
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Monitor(string protocolId, bool monitor = true)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null) return NotFound();

            await _protocols.SetMonitoringAsync(protocol.Id!, CurrentUserId, monitor);
            await _audit.LogAsync(User, monitor ? AuditActions.MonitorStarted : AuditActions.MonitorStopped, protocol: protocol);

            return await RefreshAsync(protocol.Id!,
                monitor ? "Added to your monitored proposals. You can now assign a reviewer, add feedback and record a decision."
                        : "Removed from your monitored proposals.");
        }

        // Assign Reviewer. Only an exact email match is accepted (the use case says the account
        // should only show when the full username is entered), and unknown, inactive and
        // non-reviewer accounts all get the same message so the form can't be used to look people up.
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> AssignReviewer(string protocolId, string email)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null) return NotFound();

            if (!protocol.IsMonitoredBy(CurrentUserId))
                return Rejected("Click \"Monitor Proposal\" first. Only monitored proposals can be managed.");

            if (protocol.IsDecided)
                return Rejected("This proposal already has a final decision, so no reviewer can be assigned.");

            var reviewer = string.IsNullOrWhiteSpace(email) ? null : await _users.GetUserByEmailAsync(email);
            if (reviewer?.Id == null || !reviewer.IsActive || IrbRoles.Normalize(reviewer.Role) != IrbRoles.Reviewer)
                return Rejected("No active IRB Reviewer account uses that email. Enter the reviewer's full TAMIU email address.");

            string reviewerName = $"{reviewer.FirstName} {reviewer.LastName}".Trim();

            if (protocol.ActiveReviewers().Any(r => r.ReviewerUserId == reviewer.Id))
                return Rejected($"{reviewerName} is already assigned to this proposal.");

            if (!await _protocols.AssignReviewerAsync(protocol, reviewer, CurrentUserId, CurrentUserName))
                return Rejected("The reviewer could not be assigned. Please close the pop-up and try again.");

            await _notifications.NotifyAsync(reviewer.Id, "New review assignment",
                $"{CurrentUserName} asked you to review protocol {protocol.ProtocolNumber}: {protocol.Title}. Accept or decline it on your dashboard.",
                protocol);
            await _audit.LogAsync(User, AuditActions.ReviewerAssigned, details: reviewer.Email, protocol: protocol, targetUserId: reviewer.Id);

            _logger.LogInformation("Reviewer {Reviewer} assigned to protocol {Number} by {Admin}",
                reviewer.Email, protocol.ProtocolNumber, IrbClaims.UserEmail(User));

            return await RefreshAsync(protocol.Id!, $"Review assignment sent to {reviewerName}. They can accept or decline it; you'll be notified either way.");
        }

        // Remove a Co-PI who was added by mistake (Add a Co-PI use case, alternative flow).
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> RemoveCoPI(string protocolId, string coPiUserId)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null) return NotFound();

            if (!protocol.IsMonitoredBy(CurrentUserId))
                return Rejected("Click \"Monitor Proposal\" first. Only monitored proposals can be managed.");

            if (string.IsNullOrEmpty(coPiUserId) || !protocol.CoPIUserIds.Contains(coPiUserId))
                return Rejected("That person is not a Co-PI on this proposal.");

            await _protocols.RemoveCoPIAsync(protocol.Id!, coPiUserId);

            var removed = await _users.GetUserByIdAsync(coPiUserId);
            string removedName = removed == null ? "A Co-PI" : $"{removed.FirstName} {removed.LastName}".Trim();

            await _notifications.NotifyAsync(coPiUserId, "Removed from a proposal",
                $"ORSP removed you as a Co-PI on protocol {protocol.ProtocolNumber}: {protocol.Title}.", protocol);
            await _notifications.NotifyAsync(protocol.PIUserId, "Co-PI removed",
                $"ORSP removed {removedName} as a Co-PI on protocol {protocol.ProtocolNumber}.", protocol);
            await _audit.LogAsync(User, AuditActions.CoPIRemoved, details: removed?.Email, protocol: protocol, targetUserId: coPiUserId);

            return await RefreshAsync(protocol.Id!, $"{removedName} was removed as a Co-PI.");
        }

        // Accept/Deny. Only after the assigned reviewer marked the review completed, and only
        // these two values (the policy on the class already limits this to admins).
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Decide(string protocolId, string status)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null) return NotFound();

            if (!protocol.IsMonitoredBy(CurrentUserId))
                return Rejected("Click \"Monitor Proposal\" first. Only monitored proposals can be managed.");

            if (!ProtocolStatuses.AdminCanSet.Contains(status))
                return Rejected("Choose Accepted or Denied.");

            if (protocol.CurrentStatus != ProtocolStatuses.ReviewCompleted)
                return Rejected("A decision can only be recorded after the assigned reviewer marks the review completed.");

            await _protocols.UpdateStatusAsync(protocol.Id!, status, CurrentUserId, CurrentUserName, $"Decision by ORSP: {status}.");

            string verb = status == ProtocolStatuses.Accepted ? "accepted" : "denied";
            await _notifications.NotifyAsync(
                protocol.UserIdsWithAccess().Where(id => id != CurrentUserId),
                $"Protocol {protocol.ProtocolNumber} {verb}",
                $"ORSP has {verb} \"{protocol.Title}\".",
                protocol);
            await _audit.LogAsync(User, AuditActions.StatusChanged, details: status, protocol: protocol);

            return await RefreshAsync(protocol.Id!, $"Status updated to {status}. Everyone with access to this proposal has been notified.");
        }

        // Provide Feedback: goes to the PI and Co-PIs (reviewers never see it).
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> AddFeedback(string protocolId, string text)
        {
            var protocol = await _protocols.GetByIdAsync(protocolId);
            if (protocol == null) return NotFound();

            if (!protocol.IsMonitoredBy(CurrentUserId))
                return Rejected("Click \"Monitor Proposal\" first. Only monitored proposals can be managed.");

            text = (text ?? string.Empty).Trim();
            if (text.Length == 0)
                return Rejected("Type your feedback first.");
            if (text.Length > 5000)
                return Rejected("Feedback is limited to 5,000 characters.");

            await _protocols.AddFeedbackAsync(protocol.Id!, new ProtocolFeedback
            {
                AuthorUserId = CurrentUserId,
                AuthorName = CurrentUserName,
                Text = text,
                CreatedDate = DateTime.UtcNow,
            });

            await _notifications.NotifyAsync(
                new[] { protocol.PIUserId }.Concat(protocol.CoPIUserIds),
                $"New feedback on protocol {protocol.ProtocolNumber}",
                $"The ORSP office added feedback on \"{protocol.Title}\". Open the proposal to read it.",
                protocol);
            await _audit.LogAsync(User, AuditActions.FeedbackAdded, protocol: protocol);

            return await RefreshAsync(protocol.Id!, "Feedback sent to the PI and Co-PIs.");
        }

        // ---------- Accounts ----------

        // Create Account step 4: new accounts have no recognized role until an admin verifies them.
        // Also where an admin removes (deactivates) a user with the wrong role access.
        [HttpGet]
        public async Task<IActionResult> Users()
        {
            var users = await _users.GetAllAsync();
            return View(new AdminUsersViewModel { Users = users, CurrentUserId = CurrentUserId });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UpdateUser(string userId, string role, bool isActive, string? returnUrl = null)
        {
            var target = await _users.GetUserByIdAsync(userId);
            if (target == null) return NotFound();

            bool roleAllowed = role == IrbRoles.Unverified || IrbRoles.AssignableRoles.Any(r => r.Value == role);
            if (!roleAllowed)
            {
                TempData["UsersError"] = "Choose a valid role.";
                return BackToAccounts(returnUrl);
            }

            // An admin can't lock themselves out by mistake.
            if (target.Id == CurrentUserId && (!isActive || IrbRoles.Normalize(role) != IrbRoles.Admin))
            {
                TempData["UsersError"] = "You can't deactivate your own account or remove your own admin role.";
                return BackToAccounts(returnUrl);
            }

            bool wasVerified = IrbRoles.Normalize(target.Role) != null;
            await _users.UpdateRoleAndStatusAsync(target.Id!, role, isActive);
            await _audit.LogAsync(User, AuditActions.UserUpdated, details: $"role={role}; active={isActive}", targetUserId: target.Id);

            string targetName = $"{target.FirstName} {target.LastName}".Trim();
            if (isActive && !wasVerified && IrbRoles.Normalize(role) != null)
            {
                await _notifications.NotifyAsync(target.Id!, "Your account has been verified",
                    $"An ORSP administrator verified your account as {IrbRoles.Label(role)}. You now have access to your dashboard.");
                TempData["UsersMessage"] = $"{targetName} was verified as {IrbRoles.Label(role)}.";
            }
            else
            {
                TempData["UsersMessage"] = isActive
                    ? $"{targetName} updated ({IrbRoles.Label(role)})."
                    : $"{targetName} was deactivated and can no longer sign in.";
            }

            _logger.LogInformation("User {Target} set to role {Role}, active={Active} by {Admin}",
                target.Email, role, isActive, IrbClaims.UserEmail(User));

            return BackToAccounts(returnUrl);
        }

        // The account forms live on both the dashboard and the Accounts page; go back to whichever sent us.
        private IActionResult BackToAccounts(string? returnUrl) =>
            !string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl)
                ? LocalRedirect(returnUrl)
                : RedirectToAction(nameof(Users));
    }
}
