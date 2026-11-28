// Toy app for the Araxy benchmark. Test data: read, never run.
package tickets

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import org.apache.commons.text.StringEscapeUtils
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.time.LocalDate
import java.time.temporal.IsoFields

private val exportDir = File("/srv/support/exports")

suspend fun showTicket(call: ApplicationCall) {
    val ref = call.parameters["id"].orEmpty()
    val stmt = db.prepareStatement("SELECT subject, status, created_at FROM tickets WHERE ref = ?")
    stmt.setString(1, ref)
    val row = stmt.executeQuery()
    if (!row.next()) return call.respond(HttpStatusCode.NotFound)
    val age = formatAge(row.getTimestamp("created_at").time)
    call.respondText("${row.getString("subject")} [${row.getString("status")}] opened $age ago")
}

suspend fun pingWebhook(call: ApplicationCall) {
    val target = call.receiveParameters()["url"].orEmpty()
    val connection = URL(target).openConnection() as HttpURLConnection
    connection.connectTimeout = 3000
    val status = connection.responseCode
    val body = connection.inputStream.bufferedReader().readText()
    call.respondText("Webhook answered $status: ${body.take(200)}")
}

suspend fun downloadExport(call: ApplicationCall) {
    val fileName = call.request.queryParameters["file"] ?: return call.respond(HttpStatusCode.BadRequest)
    val file = File(exportDir, fileName)
    if (!file.exists()) return call.respond(HttpStatusCode.NotFound)
    call.respondFile(file)
}

fun weeklyDigestSubject(): String {
    val week = LocalDate.now().get(IsoFields.WEEK_OF_WEEK_BASED_YEAR)
    return "Support digest, week $week"
}

fun archiveTicket(id: Int, label: String): File {
    val target = File(exportDir, "$label.tar.gz")
    val process = Runtime.getRuntime().exec(arrayOf("sh", "-c", "tar -czf ${target.path} -C /srv/support/tickets $id"))
    process.waitFor()
    return target
}

suspend fun previewReply(call: ApplicationCall) {
    val reply = call.receiveParameters()["reply"].orEmpty()
    val text = StringEscapeUtils.escapeHtml4(reply)
    call.respondText("<blockquote class=\"reply\">$text</blockquote>", ContentType.Text.Html)
}
