using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // "Search For a Proposal". ORSP Admins only.
    // The filters arrive in the query string (see ProtocolSearch), so a search can be bookmarked
    // and the Back button works. Selecting a result opens the admin pop-up (AdminController.Details).
    [Authorize(Policy = IrbRoles.AdminPolicy)]
    public class SearchController : Controller
    {
        private readonly MongoProtocolService _protocols;
        private readonly ILogger<SearchController> _logger;

        public SearchController(MongoProtocolService protocols, ILogger<SearchController> logger)
        {
            _protocols = protocols;
            _logger = logger;
        }

        [HttpGet]
        public async Task<IActionResult> Index(ProtocolSearch search)
        {
            string userId = IrbClaims.UserId(User);

            try
            {
                var results = await _protocols.SearchAsync(search, userId);
                return View(new SearchViewModel { Search = search, Results = results, CurrentUserId = userId });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Proposal search failed for {Admin}", IrbClaims.UserEmail(User));
                return View(new SearchViewModel { Search = search, CurrentUserId = userId, LoadFailed = true });
            }
        }
    }
}
