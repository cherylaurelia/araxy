# Toy app for the Araxy benchmark. Test data: read, never run.
require "fileutils"

module ResumeStore
  RESUME_DIR = Rails.root.join("storage", "resumes").to_s
  LETTERS_DIR = Rails.root.join("storage", "letters").to_s
  RETENTION = 30 * 24 * 60 * 60

  def self.read_resume(name)
    path = File.join(RESUME_DIR, name)
    File.binread(path)
  end

  def self.prune_old_files
    cutoff = Time.now - RETENTION
    Dir.glob(File.join(RESUME_DIR, "*.pdf")).each do |path|
      FileUtils.rm_f(path) if File.mtime(path) < cutoff
    end
  end

  def self.read_cover_letter(name)
    path = File.expand_path(name.to_s, LETTERS_DIR)
    raise ArgumentError, "not found" unless path.start_with?(LETTERS_DIR + File::SEPARATOR)
    File.read(path)
  end
end
