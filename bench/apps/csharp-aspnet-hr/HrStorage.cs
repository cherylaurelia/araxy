// Toy app for the Araxy benchmark. Test data: read, never run.
namespace HrRecords;

public static class HrStorage
{
    private const string DocumentRoot = "/srv/hr/documents";

    public static string[] ListTemplates()
    {
        return Directory.GetFiles("/srv/hr/templates", "*.docx").Select(p => Path.GetFileName(p)).ToArray();
    }

    public static byte[] ReadDocument(string fileName)
    {
        var path = Path.Combine(DocumentRoot, fileName);
        return File.ReadAllBytes(path);
    }
}
