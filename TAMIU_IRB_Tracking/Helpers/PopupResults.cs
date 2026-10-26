using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

namespace TAMIU_IRB_Tracking.Helpers
{
    // Answers for the forms inside the proposal pop-ups (site.js). A 422 tells the script to show
    // the message next to the form instead of replacing the pop-up.
    public static class PopupResults
    {
        public static ContentResult Problem(string message) => new()
        {
            StatusCode = StatusCodes.Status422UnprocessableEntity,
            ContentType = "text/html",
            Content = $"<div class=\"alert alert-warning mb-0\" role=\"alert\">{HtmlEncoder.Default.Encode(message)}</div>"
        };
    }
}
