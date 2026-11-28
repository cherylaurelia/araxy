// Toy app for the Araxy benchmark. Test data: read, never run.
using System.Diagnostics;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace HrRecords.Controllers;

[ApiController]
[Route("api/documents")]
public class DocumentsController : ControllerBase
{
    private static readonly string PolicyRoot = Path.GetFullPath("/srv/hr/policies");

    [HttpGet("policies")]
    public IActionResult GetPolicy([FromQuery] string name)
    {
        var fullPath = Path.GetFullPath(Path.Combine(PolicyRoot, name));
        if (!fullPath.StartsWith(PolicyRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return NotFound();
        }
        return PhysicalFile(fullPath, "application/pdf");
    }

    [HttpPost("archive")]
    public IActionResult ExportArchive([FromForm] string employeeId)
    {
        using var proc = Process.Start("/bin/sh", "-c \"tar -czf /srv/hr/exports/" + employeeId + ".tgz /srv/hr/records/" + employeeId + "\"")!;
        proc.WaitForExit();
        return Ok();
    }

    [HttpPost("profile-import")]
    public IActionResult ImportProfile(IFormFile upload)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() };
        using var reader = XmlReader.Create(upload.OpenReadStream(), settings);
        var doc = new XmlDocument();
        doc.Load(reader);
        return Ok(new { name = doc.SelectSingleNode("/profile/name")?.InnerText });
    }

    [HttpGet("files")]
    public IActionResult Download([FromQuery] string name)
    {
        var bytes = HrStorage.ReadDocument(name);
        return File(bytes, "application/octet-stream");
    }

    [HttpPost("letters")]
    public IActionResult GenerateLetter([FromForm] int employeeId, [FromForm] string recipient)
    {
        var psi = new ProcessStartInfo("/usr/local/bin/hr-letter") { UseShellExecute = false };
        psi.ArgumentList.Add("--employee");
        psi.ArgumentList.Add(employeeId.ToString());
        psi.ArgumentList.Add("--recipient");
        psi.ArgumentList.Add(recipient);
        using var proc = Process.Start(psi)!;
        proc.WaitForExit();
        return Ok();
    }
}
