# Toy app for the Araxy benchmark. Test data: read, never run.
class JobsController < ApplicationController
  VIEW_PATHS = {
    "recent" => "/jobs?sort=recent",
    "salary" => "/jobs?sort=salary",
    "remote" => "/jobs?remote=1"
  }.freeze

  def search
    term = params[:q].to_s
    @jobs = Job.where("title LIKE '%#{term}%' OR description LIKE '%#{term}%'")
               .order(posted_at: :desc)
    render :index
  end

  def switch_view
    redirect_to VIEW_PATHS.fetch(params[:view], jobs_path)
  end

  def preview
    headline = params[:headline]
    render html: "<div class=\"job-preview\"><h2>#{headline}</h2></div>".html_safe
  end

  def index
    @jobs = Job.where(status: "open").order(posted_at: :desc).limit(50)
  end

  def by_company
    @jobs = Job.where("company_id = ? AND status = ?", params[:company_id], "open")
    render :index
  end

  def export
    folder = params[:folder]
    system("tar -czf /tmp/job_export.tgz -C /var/jobboard/exports #{folder}")
    send_file "/tmp/job_export.tgz"
  end
end
