Rails.application.configure do
  config.enable_reloading = false
  config.eager_load = true
  config.consider_all_requests_local = true
  config.secret_key_base = "synthetic_test_rails_secret_key_base_do_not_use_in_prod_9876543210"
end
