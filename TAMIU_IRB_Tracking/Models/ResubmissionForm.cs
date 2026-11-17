namespace TAMIU_IRB_Tracking.Models
{
    // What the PI's "Resubmit" form in the submission pop-up posts
    // (Views/Protocols/_SubmissionDetails.cshtml). Files are optional; the response is required.
    public class ResubmissionForm
    {
        public string ProtocolId { get; set; } = string.Empty;
        public string? Response { get; set; }

        public IFormFile? ProtocolFile { get; set; }
        public List<IFormFile> ConsentFiles { get; set; } = new();
        public List<IFormFile> RecruitmentFiles { get; set; } = new();
        public List<IFormFile> OtherFiles { get; set; } = new();

        // Every non-empty uploaded file with the category it was uploaded under.
        public IEnumerable<(string Category, IFormFile File)> AllFiles()
        {
            if (ProtocolFile != null && ProtocolFile.Length > 0)
                yield return ("ProtocolNarrative", ProtocolFile);

            foreach (var f in ConsentFiles.Where(f => f.Length > 0))
                yield return ("ConsentForm", f);
            foreach (var f in RecruitmentFiles.Where(f => f.Length > 0))
                yield return ("Recruitment", f);
            foreach (var f in OtherFiles.Where(f => f.Length > 0))
                yield return ("Other", f);
        }
    }
}
