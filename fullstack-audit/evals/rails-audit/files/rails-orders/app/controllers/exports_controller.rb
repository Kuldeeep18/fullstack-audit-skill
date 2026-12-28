class ExportsController < ApplicationController
  def download
    send_file params[:path]
  end

  def terms
    send_file Rails.root.join("public/terms.pdf"), disposition: "inline"
  end
end
