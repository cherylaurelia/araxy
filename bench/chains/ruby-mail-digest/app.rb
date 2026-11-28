# Toy app for the Araxy benchmark. Test data: read, never run.
require 'sinatra'
require 'json'
require_relative 'services'

configure do
  Store.setup_schema
end

before do
  content_type :json
end

helpers do
  def current_user_id
    id = request.env['HTTP_X_USER_ID'].to_i
    halt 401, { error: 'sign in first' }.to_json unless id.positive?
    id
  end
end

post '/preferences' do
  email = params[:email]
  greeting = params[:greeting]
  Preferences.update(current_user_id, email, greeting, params[:frequency])
  { saved: true }.to_json
end

post '/jobs/digest' do
  token = request.env['HTTP_X_JOB_TOKEN'].to_s
  halt 403 unless Rack::Utils.secure_compare(ENV.fetch('JOB_TOKEN'), token)
  { sent: Digests.run_all }.to_json
end

post '/subscribers/verify' do
  email = params[:email]
  Subscribers.check_address(email).to_json
end

post '/digest/preview' do
  email = params[:email]
  { queued: Digests.send_preview(email) }.to_json
end

get '/issues' do
  topic = params[:topic]
  Catalog.by_topic(topic).to_json
end

get '/issues/recent' do
  order = params[:order]
  Catalog.recent(order).to_json
end

get '/archive' do
  file = params[:file]
  text = Archive.issue_text(file)
  halt 404, { error: 'no such issue' }.to_json if text.nil?
  { text: text }.to_json
end

get '/layouts' do
  name = params[:name]
  text = Archive.layout_text(name)
  halt 404, { error: 'no such layout' }.to_json unless text
  { text: text }.to_json
end
