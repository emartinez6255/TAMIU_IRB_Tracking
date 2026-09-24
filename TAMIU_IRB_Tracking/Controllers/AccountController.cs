using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Data;

namespace TAMIU_IRB_Tracking.Controllers
{
    public class AccountController : Controller
    {
        private readonly ApplicationDbContext _context;

        public AccountController(ApplicationDbContext context)
        {
            _context = context;
        }

        [HttpGet]
        public IActionResult Login()
        {
            return View();
        }

        [HttpPost]
        public IActionResult Login(string email, string password)
        {
            var user = _context.Users
                .FirstOrDefault(u => u.Email == email && u.PasswordHash == password);

            if (user != null)
            {
                return Content($"Login successful! Welcome {user.FirstName}.");
        }
            
            return Content("Invalid email or password.");
        }
    }
}