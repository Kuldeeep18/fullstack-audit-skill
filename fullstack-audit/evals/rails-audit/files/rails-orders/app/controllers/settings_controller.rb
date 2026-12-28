class SettingsController < ApplicationController
  skip_before_action :verify_authenticity_token, only: [:update]

  def update
    current_user.update!(notification_email: params[:notification_email])
    head :no_content
  end
end
