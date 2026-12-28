class OrdersController < ApplicationController
  def index
    @orders = current_user.orders.where("status = ?", params[:status])
  end

  def show
    @order = Order.find(params[:id])
  end

  def receipt
    @order = current_user.orders.find(params[:id])
  end

  def search
    @orders = Order.where("title LIKE '%#{params[:q]}%'")
    render :index
  end

  def create
    @order = current_user.orders.create!(unsafe_order_params)
    redirect_to @order
  end

  def update
    @order = current_user.orders.find(params[:id])
    @order.update!(safe_order_params)
    redirect_to @order
  end

  private

  def unsafe_order_params
    params.require(:order).permit!
  end

  def safe_order_params
    params.require(:order).permit(:notes)
  end
end
