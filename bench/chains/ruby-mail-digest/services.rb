# Toy app for the Araxy benchmark. Test data: read, never run.
require_relative 'store'

ARCHIVE_DIR = File.expand_path('archive', __dir__)
LAYOUT_DIR = File.expand_path('layouts', __dir__)

module Preferences
  FREQUENCIES = %w[daily weekly].freeze

  def self.update(user_id, email, greeting, frequency)
    frequency = 'weekly' unless FREQUENCIES.include?(frequency)
    Store.save_preference(user_id, email.to_s.strip, greeting.to_s, frequency)
  end
end

module Subscribers
  def self.check_address(email)
    domain = email.to_s.split('@').last.to_s
    hosts = Mailer.mx_records(domain)
    { domain: domain, deliverable: !hosts.empty? }
  end
end

module Catalog
  SORT_COLUMNS = { 'date' => 'published_at', 'title' => 'title', 'topic' => 'topic' }.freeze

  def self.by_topic(topic)
    Store.select_issues("WHERE topic = '#{topic}' ORDER BY published_at DESC")
  end

  def self.recent(order)
    column = SORT_COLUMNS.fetch(order.to_s, 'published_at')
    Store.select_issues("ORDER BY #{column} DESC LIMIT 20")
  end
end

module Archive
  def self.issue_text(file)
    Store.read_file(File.join(ARCHIVE_DIR, file.to_s))
  end

  def self.layout_text(name)
    path = Store.resolve_within(LAYOUT_DIR, name)
    path && Store.read_file(path)
  end
end

module Digests
  DEFAULT_GREETING = 'Hello <%= reader %>, <%= items.size %> new stories this week.'.freeze

  def self.week_label
    Time.now.strftime('week %V of %G')
  end

  def self.send_preview(email)
    lines = Catalog.recent('date').map { |issue| "- #{issue['title']}" }
    Mailer.deliver(email.to_s.strip, 'Digest preview', "#{week_label}\n#{lines.join("\n")}")
  end

  def self.compose(pref, items)
    greeting = pref['greeting'].to_s.empty? ? DEFAULT_GREETING : pref['greeting']
    reader = pref['email'].to_s.split('@').first
    intro = Mailer.render(greeting, reader, items)
    "#{intro}\n\n#{items.map { |issue| "- #{issue['title']}" }.join("\n")}"
  end

  def self.run_all
    items = Catalog.recent('date')
    Store.all_preferences.count do |pref|
      Mailer.deliver(pref['email'].to_s, "Your digest for #{week_label}", compose(pref, items))
    end
  end
end
