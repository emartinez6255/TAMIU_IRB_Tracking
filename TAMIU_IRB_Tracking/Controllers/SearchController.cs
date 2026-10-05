using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;

namespace TAMIU_IRB_Tracking.Controllers
{
    // "Search For a Proposal". ORSP Admins only.
    [Authorize(Policy = IrbRoles.AdminPolicy)]
    public class SearchController : Controller
    {
        // TODO: accept the search text and filters as parameters and query MongoDB.
        public IActionResult Index()
        {
            return View();
        }
    }
}
