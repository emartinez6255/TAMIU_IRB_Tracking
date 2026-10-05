using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;

namespace TAMIU_IRB_Tracking.Controllers
{
    // Requires login (the app's fallback policy). The dashboard shown is decided only by
    // the role in the user's login cookie, never by anything the browser sends.
    public class DashboardController : Controller
    {
        public IActionResult Index()
        {
            // null = role not recognized / account not verified yet
            ViewData["Role"] = IrbRoles.GetRole(User);
            return View();
        }
    }
}
