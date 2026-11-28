// Toy app for the Araxy benchmark. Test data: read, never run.
package tickets

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.sql.DriverManager

val db = DriverManager.getConnection("jdbc:postgresql://localhost/support")
val attachmentRoot: File = File("/srv/support/attachments").canonicalFile
private val diagnosticCommands = mapOf("disk" to listOf("df", "-h", "/srv/support"), "uptime" to listOf("uptime"))

fun Application.ticketModule() {
    routing {
        get("/tickets/search") { searchTickets(call) }
        get("/tickets/{id}") { showTicket(call) }
        get("/attachments/{name}") { downloadAttachment(call) }
        get("/exports") { downloadExport(call) }
        post("/tickets/{id}/preview") { renderPreview(call) }
        post("/tickets/{id}/replies/preview") { previewReply(call) }
        post("/tickets/{id}/export") { exportTicket(call) }
        post("/admin/diagnostics") { runDiagnostics(call) }
        post("/webhooks/test") { pingWebhook(call) }
    }
}

suspend fun searchTickets(call: ApplicationCall) {
    val term = call.request.queryParameters["q"].orEmpty()
    val rows = db.createStatement().executeQuery("SELECT id, subject FROM tickets WHERE subject LIKE '%$term%' ORDER BY id DESC")
    val out = StringBuilder()
    while (rows.next()) {
        out.append(rows.getInt("id")).append('\t').append(rows.getString("subject")).append('\n')
    }
    call.respondText(out.toString())
}

suspend fun runDiagnostics(call: ApplicationCall) {
    val check = call.receiveParameters()["check"].orEmpty()
    val command = diagnosticCommands[check] ?: return call.respond(HttpStatusCode.BadRequest)
    val process = ProcessBuilder(command).redirectErrorStream(true).start()
    val output = process.inputStream.bufferedReader().readText()
    process.waitFor()
    call.respondText(output)
}

fun formatAge(createdAtMillis: Long, nowMillis: Long = System.currentTimeMillis()): String {
    val minutes = (nowMillis - createdAtMillis) / 60_000
    return when {
        minutes < 60 -> "${minutes}m"
        minutes < 1440 -> "${minutes / 60}h"
        else -> "${minutes / 1440}d"
    }
}

suspend fun downloadAttachment(call: ApplicationCall) {
    val name = call.parameters["name"] ?: return call.respond(HttpStatusCode.BadRequest)
    val file = File(attachmentRoot, name).canonicalFile
    if (!file.toPath().startsWith(attachmentRoot.toPath()) || !file.isFile) return call.respond(HttpStatusCode.NotFound)
    call.respondFile(file)
}

suspend fun exportTicket(call: ApplicationCall) {
    val id = call.parameters["id"]?.toIntOrNull() ?: return call.respond(HttpStatusCode.BadRequest)
    val label = call.receiveParameters()["label"] ?: "ticket-$id"
    val archive = archiveTicket(id, label)
    call.respondText("Export ready: ${archive.name}")
}

suspend fun renderPreview(call: ApplicationCall) {
    val body = call.receiveParameters()["body"].orEmpty()
    call.respondText("<div class=\"ticket-body\">$body</div>", ContentType.Text.Html)
}
