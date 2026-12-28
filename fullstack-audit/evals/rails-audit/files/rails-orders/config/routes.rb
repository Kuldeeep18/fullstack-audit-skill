Rails.application.routes.draw do
  resources :orders, only: [:index, :show, :create, :update] do
    collection do
      get :search
    end
    member do
      get :receipt
    end
  end

  namespace :admin do
    resources :orders, only: [:index, :destroy]
  end

  scope "/api" do
    post "webhooks/stripe", to: "webhooks#stripe"
  end

  patch "/settings", to: "settings#update"
  get "/exports/download", to: "exports#download"
  get "/exports/terms", to: "exports#terms"
end
