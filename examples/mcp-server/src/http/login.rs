//! Signing in and out. The consent page sends a person who isn't signed in here, and `Redirect::intended` sends them
//! back to it afterwards.

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::view::View;

use crate::models::User;

/// The home page: who is signed in.
pub async fn home(auth: Auth<User>) -> laravel::Result<View> {
    let user = auth.user().await?;
    Ok(view("home", data! { user }))
}

/// The sign-in form.
#[laravel::auth::page(login)]
pub async fn show() -> View {
    view("login", ())
}

/// The sign-in form's fields.
#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[transform(lowercase)]
    #[validate(required, email)]
    email: String,
    #[validate(required)]
    password: Password,
}

/// Signs the person in, and sends them back to the page they were on, such as the consent page.
pub async fn login(auth: Auth<User>, form: Valid<Login>) -> laravel::Result<Redirect> {
    auth.attempt(&form.email, &form.password).await?;
    Ok(Redirect::intended(home, ()))
}

/// Signs the person out.
pub async fn logout(auth: Auth<User>) -> laravel::Result<Redirect> {
    auth.logout().await?;
    Ok(Redirect::to("/"))
}
