using System.ComponentModel.DataAnnotations;

namespace TAMIU_IRB_Tracking.Models
{
    // What the "Submit an IRB Proposal" form posts. Property names match the
    // name="..." attributes in Views/Protocols/Create.cshtml.
    public class ProtocolSubmission
    {
        // A random id put in the form when the page opens. Sending the same form twice
        // (double-click, or Submit again while a slow upload is running) saves it only once.
        public string? SubmissionKey { get; set; }

        [Required(ErrorMessage = "Study title is required.")]
        [MaxLength(255)]
        public string Title { get; set; } = string.Empty;

        [Required(ErrorMessage = "Summary / abstract is required.")]
        public string Description { get; set; } = string.Empty;

        [Required(ErrorMessage = "Department is required.")]
        public string Department { get; set; } = string.Empty;

        public string? ReviewType { get; set; }
        public DateTime? StartDate { get; set; }
        public DateTime? EndDate { get; set; }

        [Range(1, 100000, ErrorMessage = "Expected number of participants must be at least 1.")]
        public int? ParticipantCount { get; set; }

        public string? Population { get; set; }
        public List<string> VulnerableGroups { get; set; } = new();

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
