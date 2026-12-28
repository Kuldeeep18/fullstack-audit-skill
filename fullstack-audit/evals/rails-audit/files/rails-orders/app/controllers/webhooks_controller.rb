class WebhooksController < ApplicationController
  skip_before_action :authenticate_user!, only: [:stripe]
  skip_before_action :verify_authenticity_token, only: [:stripe]

  def stripe
    payload = request.raw_post
    expected = OpenSSL::HMAC.hexdigest("SHA256", ENV.fetch("STRIPE_WEBHOOK_SECRET"), payload)
    provided = request.headers["X-Stripe-Signature"].to_s
    return head :unauthorized unless ActiveSupport::SecurityUtils.secure_compare(expected, provided)

    head :ok
  end
end
