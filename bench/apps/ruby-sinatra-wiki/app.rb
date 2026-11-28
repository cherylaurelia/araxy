# Toy app for the Araxy benchmark. Test data: read, never run.
require "sinatra"
require "yaml"
require "open3"
require "base64"
require "erb"
require "json"
require_relative "store"

ATTACHMENTS_DIR = File.expand_path("attachments", __dir__)
HISTORY_DIR = File.expand_path("history", __dir__)

def show_page
  slug = params[:slug].to_s
  page = Store.db.execute("SELECT slug, title, body, updated_at FROM pages WHERE slug = ?", [slug]).first
  halt 404, "No such page" unless page
  erb :page, locals: { page: page, links: nav_links }
end

def download_attachment
  name = params[:name].to_s
  path = File.join(ATTACHMENTS_DIR, name)
  halt 404, "No such file" unless File.file?(path)
  send_file path
end

def record_revision
  message = params[:message].to_s.strip
  halt 400, "Message required" if message.empty?
  output, status = Open3.capture2e("git", "-C", HISTORY_DIR, "commit", "--all", "-m", message)
  halt 500, output unless status.success?
  redirect "/pages/home"
end

def preview_page
  body = params[:body].to_s
  html = ERB.new(body).result(binding)
  erb :preview, locals: { html: html, links: nav_links }
end

def nav_links
  [["Home", "/pages/home"], ["Search", "/search"], ["Changes", "/changes"], ["Import", "/import"]]
end

def import_preview
  data = YAML.safe_load(request.body.read, permitted_classes: [], aliases: false)
  pages = Array(data).select { |entry| entry.is_a?(Hash) }
  content_type :json
  { count: pages.size, titles: pages.map { |entry| entry["title"].to_s } }.to_json
end

def search_wiki
  term = params[:q].to_s.strip
  results = term.empty? ? [] : Store.search_pages(term)
  erb :search, locals: { term: term, results: results, links: nav_links }
end

def show_raw
  requested = File.expand_path(params[:file].to_s, HISTORY_DIR)
  halt 403, "Forbidden" unless requested.start_with?(HISTORY_DIR + File::SEPARATOR)
  halt 404, "No such revision" unless File.file?(requested)
  content_type :text
  File.read(requested)
end

def changes_by_author
  author = params[:author].to_s
  log = `git -C #{HISTORY_DIR} log --oneline --author=#{author}`
  content_type :text
  log
end

def restore_draft
  blob = request.cookies["draft"]
  halt 400, "No draft saved" unless blob
  draft = Marshal.load(Base64.urlsafe_decode64(blob))
  erb :edit, locals: { page: draft, links: nav_links }
end

get("/") { redirect "/pages/home" }
get("/pages/:slug") { show_page }
get("/attachments") { download_attachment }
post("/revisions") { record_revision }
post("/preview") { preview_page }
post("/import") { import_preview }
get("/search") { search_wiki }
get("/raw") { show_raw }
get("/changes") { changes_by_author }
get("/drafts/restore") { restore_draft }
