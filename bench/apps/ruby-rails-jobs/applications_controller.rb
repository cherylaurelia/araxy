# Toy app for the Araxy benchmark. Test data: read, never run.
require "open3"

class ApplicationsController < ApplicationController
  def create
    @application = Application.new(application_params)
    if @application.save
      redirect_to params[:return_to], allow_other_host: true
    else
      render :new, status: :unprocessable_entity
    end
  end

  def resume_text
    upload = params.require(:resume)
    text, status = Open3.capture2("pdftotext", "-layout", upload.path, "-")
    return head(:unprocessable_entity) unless status.success?
    render plain: text
  end

  def download
    filename = params[:filename]
    data = ResumeStore.read_resume(filename)
    send_data data, filename: File.basename(filename), type: "application/pdf"
  end

  def cover_letter
    letter = ResumeStore.read_cover_letter(params[:name])
    render plain: letter
  end

  private

  def application_params
    params.require(:application).permit(:job_id, :name, :email, :resume)
  end
end
