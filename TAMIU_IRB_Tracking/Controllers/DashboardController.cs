using System.Security.Claims;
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
        private readonly ILogger<DashboardController> _logger;

        public DashboardController(MongoProtocolService protocols, ILogger<DashboardController> logger)
        {
            _protocols = protocols;
            _logger = logger;
        }

        public async Task<IActionResult> Index()
        {
            // null = role not recognized / account not verified yet
            string? role = IrbRoles.GetRole(User);
            ViewData["Role"] = role;

            // PIs (and Co-PIs, who share the same dashboard page) see their own proposals.
            if (role is IrbRoles.PI or IrbRoles.CoPI)
            {
                string userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
                try
                {
                    var protocols = await _protocols.GetForUserAsync(userId);
                    return View(new PiDashboardViewModel { Protocols = protocols, CurrentUserId = userId });
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Loading dashboard proposals for {UserId} failed", userId);
                    return View(new PiDashboardViewModel { CurrentUserId = userId, LoadFailed = true });
                }
            }

            return View();
        }
    }
}
