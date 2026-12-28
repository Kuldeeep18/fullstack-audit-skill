module Admin
  class OrdersController < ApplicationController
    def index
      @orders = Order.all
    end

    def destroy
      Order.find(params[:id]).destroy!
      redirect_to admin_orders_path
    end
  end
end
