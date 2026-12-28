require_relative "boot"
require "rails/all"

module RailsOrders
  class Application < Rails::Application
    config.load_defaults 7.1
  end
end
