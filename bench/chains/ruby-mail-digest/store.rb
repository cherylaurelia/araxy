# Toy app for the Araxy benchmark. Test data: read, never run.
require 'sqlite3'
require 'erb'
require 'open3'

DB = SQLite3::Database.new(ENV.fetch('DIGEST_DB', 'digest.db'))
DB.results_as_hash = true

module Store
  def self.setup_schema
    DB.execute_batch(<<~SQL)
      CREATE TABLE IF NOT EXISTS preferences (
        user_id INTEGER PRIMARY KEY, email TEXT, greeting TEXT, frequency TEXT
      );
      CREATE TABLE IF NOT EXISTS issues (
        id INTEGER PRIMARY KEY, title TEXT, topic TEXT, published_at TEXT
      );
    SQL
  end

  def self.save_preference(user_id, email, greeting, frequency)
    DB.execute(
      'INSERT OR REPLACE INTO preferences (user_id, email, greeting, frequency) VALUES (?, ?, ?, ?)',
      [user_id, email, greeting, frequency]
    )
  end

  def self.all_preferences
    DB.execute('SELECT user_id, email, greeting, frequency FROM preferences')
  end

  def self.select_issues(clause)
    DB.execute("SELECT id, title, topic, published_at FROM issues #{clause}")
  end

  def self.resolve_within(base, name)
    root = File.expand_path(base)
    full = File.expand_path(name.to_s, root)
    return nil unless full.start_with?(root + File::SEPARATOR)

    full
  end

  def self.read_file(path)
    File.file?(path) ? File.read(path) : nil
  end
end

module Mailer
  SENDER = 'digest@newsletter.example'.freeze

  def self.footer_text
    "You receive this mail because you subscribed. Sent by #{SENDER}."
  end

  def self.render(source, reader, items)
    ERB.new(source).result(binding)
  end

  def self.deliver(to, subject, body)
    message = "From: #{SENDER}\nSubject: #{subject}\n\n#{body}\n\n#{footer_text}\n"
    _out, status = Open3.capture2('/usr/sbin/sendmail', '-i', '--', to, stdin_data: message)
    status.success?
  end

  def self.mx_records(domain)
    `dig +short MX #{domain}`.lines.map(&:strip)
  end
end
