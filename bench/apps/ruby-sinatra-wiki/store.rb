# Toy app for the Araxy benchmark. Test data: read, never run.
require "sqlite3"

module Store
  DB_PATH = File.expand_path("wiki.db", __dir__)

  module_function

  def db
    @db ||= SQLite3::Database.new(DB_PATH).tap do |conn|
      conn.results_as_hash = true
      conn.execute("CREATE TABLE IF NOT EXISTS pages (slug TEXT PRIMARY KEY, title TEXT, body TEXT, updated_at TEXT)")
    end
  end

  def search_pages(term)
    db.execute("SELECT slug, title FROM pages WHERE title LIKE '%#{term}%' OR body LIKE '%#{term}%' ORDER BY title")
  end
end
