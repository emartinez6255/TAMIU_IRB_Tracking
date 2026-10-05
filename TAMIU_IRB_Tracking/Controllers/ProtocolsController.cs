using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;

namespace TAMIU_IRB_Tracking.Controllers
{
    // PIs and Co-PIs only. When loading data, only return protocols the signed-in user
    // is the PI or a Co-PI on. Never trust a protocol ID from the browser without checking that.
    [Authorize(Policy = IrbRoles.ResearcherPolicy)]
    public class ProtocolsController : Controller
    {
        // List of protocols the signed-in user has access to.
        public IActionResult Index()
        {
            return View();
        }

        // "Submit Proposal" page (PI only).
        // TODO: add an [HttpPost] Create action that saves the protocol and uploaded files.
        // Store uploads outside wwwroot so they can't be downloaded without logging in.
        [Authorize(Policy = IrbRoles.PIPolicy)]
        public IActionResult Create()
        {
            return View();
        }
    }
}
