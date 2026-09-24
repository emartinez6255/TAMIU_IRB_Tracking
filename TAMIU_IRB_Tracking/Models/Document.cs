using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class Document
    {
        [Key]
        public int DocumentID { get; set; }

        public int ProtocolID { get; set; }

        [Required]
        [MaxLength(255)]
        public string FileName { get; set; } = string.Empty;

        [Required]
        [MaxLength(500)]
        public string FilePath { get; set; } = string.Empty;

        [MaxLength(100)]
        public string? DocumentType { get; set; }

        public int UploadedBy { get; set; }

        public DateTime UploadDate { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("UploadedBy")]
        public User? Uploader { get; set; }
    }
}