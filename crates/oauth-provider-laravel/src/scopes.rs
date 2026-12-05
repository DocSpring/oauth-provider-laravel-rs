//! Which scopes a person may grant on the consent page.
//!
//! By default the consent step grants the scopes the app asked for. Two settings on [`crate::OAuthServiceProvider`]
//! change that:
//!
//! - [`crate::OAuthServiceProvider::grant_scopes`] sets a hook that decides, for the signed-in person and the request
//!   (its app, resource and scopes), what they may grant: fewer scopes, other ones, or a refusal with a message the
//!   page shows. It can add a warning to the consent page too.
//! - [`crate::OAuthServiceProvider::restrict_scopes`] names scopes only the hook can grant. Without a hook they're
//!   never granted, so a scope that must not be handed out freely (a staff-only `admin`) stays closed until the hook
//!   that guards it is in place.
//!
//! The consent page shows what's granted and its form carries it; an approval that asks for anything else is refused,
//! so a form edited in the browser can't widen what the hook allowed.

use std::sync::Arc;

use oauth_provider::AuthorizationRequest;

/// What the consent page grants: the scopes, and a warning to show above them (plain text) if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeGrant {
    /// The scopes the token will have.
    pub scopes: Vec<String>,
    /// A warning for the consent page, such as what a powerful scope lets the app do.
    pub warning: Option<String>,
}

impl ScopeGrant {
    /// Grant these scopes.
    #[must_use]
    pub fn new<S: AsRef<str>>(scopes: &[S]) -> Self {
        Self { scopes: scopes.iter().map(|s| s.as_ref().to_string()).collect(), warning: None }
    }

    /// With a warning for the consent page (plain text).
    #[must_use]
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warning = Some(warning.into());
        self
    }
}

/// The hook [`crate::OAuthServiceProvider::grant_scopes`] sets.
pub type GrantScopes<U> = Arc<dyn Fn(&U, &AuthorizationRequest) -> Result<ScopeGrant, String> + Send + Sync>;

/// The provider's scope rules, a singleton the consent handlers read.
pub struct ScopePolicy<U> {
    pub(crate) hook: Option<GrantScopes<U>>,
    pub(crate) restricted: Vec<String>,
}

impl<U> Clone for ScopePolicy<U> {
    fn clone(&self) -> Self {
        Self { hook: self.hook.clone(), restricted: self.restricted.clone() }
    }
}

impl<U> Default for ScopePolicy<U> {
    fn default() -> Self {
        Self { hook: None, restricted: Vec::new() }
    }
}

/// Why nothing can be granted when the app asked for scopes.
pub const NOTHING_GRANTABLE: &str = "This account can't grant what the app asked for here.";

impl<U> ScopePolicy<U> {
    /// What `user` may grant for `req`.
    ///
    /// # Errors
    /// The hook's refusal; or [`NOTHING_GRANTABLE`] when the app asked for scopes and none of them can be granted
    /// (only restricted ones, and no hook).
    pub fn grant(&self, user: &U, req: &AuthorizationRequest) -> Result<ScopeGrant, String> {
        let grant = match &self.hook {
            Some(hook) => hook(user, req)?,
            None => ScopeGrant {
                scopes: req.scopes.iter().filter(|s| !self.restricted.contains(s)).cloned().collect(),
                warning: None,
            },
        };
        if grant.scopes.is_empty() && !req.scopes.is_empty() {
            return Err(NOTHING_GRANTABLE.to_string());
        }
        Ok(grant)
    }
}

/// Whether two scope lists hold the same scopes, in any order.
#[must_use]
pub(crate) fn same_scopes(a: &[String], b: &[String]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_scopes_in_another_order_match() {
        let s = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(same_scopes(&s(&["a", "b"]), &s(&["b", "a"])));
        assert!(!same_scopes(&s(&["a"]), &s(&["a", "b"])));
    }
}
