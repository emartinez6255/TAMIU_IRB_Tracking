using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;

namespace TAMIU_IRB_Tracking.Controllers
{
    // In-app notifications shown on every dashboard. Requires login (the app's fallback policy);
    // a user can only ever change their own notifications because the user id comes from the cookie.
    public class NotificationsController : Controller
    {
        private readonly MongoNotificationService _notifications;

        public NotificationsController(MongoNotificationService notifications)
        {
            _notifications = notifications;
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> MarkAllRead()
        {
            await _notifications.MarkAllReadAsync(IrbClaims.UserId(User));
            return RedirectToAction("Index", "Dashboard");
        }
    }
}
