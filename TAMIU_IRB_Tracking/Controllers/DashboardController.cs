using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // Requires login (the app's fallback policy). The dashboard shown is decided only by
    // the role in the user's login cookie, never by anything the browser sends.
    public class DashboardController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly MongoUserService _users;
        private readonly MongoNotificationService _notifications;
        private readonly ILogger<DashboardController> _logger;

        public DashboardController(
            MongoProtocolService protocols,
            MongoUserService users,
            MongoNotificationService notifications,
            ILogger<DashboardController> logger)
        {
            _protocols = protocols;
            _users = users;
            _notifications = notifications;
            _logger = logger;
        }

        public async Task<IActionResult> Index()
        {
            // null = role not recognized / account not verified yet
            string? role = IrbRoles.GetRole(User);
            ViewData["Role"] = role;

            string userId = IrbClaims.UserId(User);

            try
            {
                switch (role)
                {
                    case IrbRoles.Admin:
                        return View(new AdminDashboardViewModel
                        {
                            Monitored = await _protocols.GetMonitoredAsync(userId),
                            PendingUsers = await _users.GetPendingVerificationAsync(),
                            Notifications = await _notifications.GetRecentAsync(userId),
                        });

                    case IrbRoles.Reviewer:
                        return View(new ReviewerDashboardViewModel
                        {
                            CurrentUserId = userId,
                            Assigned = await _protocols.GetForReviewerAsync(userId),
                            Notifications = await _notifications.GetRecentAsync(userId),
                        });

                    // PIs (and Co-PIs, who share the same dashboard page) see their own proposals.
                    case IrbRoles.PI:
                    case IrbRoles.CoPI:
                        return View(new PiDashboardViewModel
                        {
                            CurrentUserId = userId,
                            Protocols = await _protocols.GetForUserAsync(userId),
                            Notifications = await _notifications.GetRecentAsync(userId),
                        });

                    default:
                        return View();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Loading the {Role} dashboard for {UserId} failed", role, userId);

                return role switch
                {
                    IrbRoles.Admin => View(new AdminDashboardViewModel { LoadFailed = true }),
                    IrbRoles.Reviewer => View(new ReviewerDashboardViewModel { CurrentUserId = userId, LoadFailed = true }),
                    _ => View(new PiDashboardViewModel { CurrentUserId = userId, LoadFailed = true }),
                };
            }
        }
    }
}
