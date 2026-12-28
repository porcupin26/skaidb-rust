//! MQTT client-id patterns: the objects of `GRANT CONNECT ON CLIENT
//! '<pattern>'`.
//!
//! A pattern is literal text, compared byte for byte (case-sensitive),
//! with two exceptions: at most one `*`, which stands for any run of
//! characters (possibly none), and an optional leading `%u`, which stands
//! for the name of the role the login acts as. `'*'` alone ([`ANY`]) is
//! the one pattern that admits only what no other grant reserves; how a
//! grant reserves the ids it admits is [`crate::RoleStore::client_id_access`].

/// The pattern that admits any id no grant reserves, and reserves none.
pub const ANY: &str = "*";
/// The leading placeholder for the name of the role the login acts as.
pub const USER: &str = "%u";
/// The longest pattern, in bytes: the broker refuses a longer client id.
pub const MAX_LEN: usize = 256;

/// Why `pattern` cannot be granted, or `Ok`. Refused: an empty pattern or
/// one longer than [`MAX_LEN`] bytes; `;`, a single quote or a control
/// character (a stored grant cannot carry them: `;` separates the parts of
/// a role's replicated state, a quote ends the SQL literal it travels in,
/// and U+001E / U+001F are the separators of other keys); more than one
/// `*`; a `%u` anywhere but at the start.
pub fn validate(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("a client-id pattern may not be empty".into());
    }
    if pattern.len() > MAX_LEN {
        return Err(format!(
            "a client-id pattern is at most {MAX_LEN} bytes, \
             the longest client id a CONNECT may name"
        ));
    }
    if pattern
        .chars()
        .any(|c| c == ';' || c == '\'' || c.is_control())
    {
        return Err(
            "a client-id pattern may not contain ';', a single quote or a control character, \
             which a stored grant cannot carry"
                .into(),
        );
    }
    if pattern.matches('*').count() > 1 {
        return Err("a client-id pattern holds at most one '*'".into());
    }
    if pattern.strip_prefix(USER).unwrap_or(pattern).contains(USER) {
        return Err(
            "'%u' stands for the role's name only at the start of a client-id pattern".into(),
        );
    }
    Ok(())
}

/// Whether `pattern` admits the client id `id` for the role `role`: a
/// leading `%u` is `role`, compared literally, and the rest is compared
/// literally except its first `*`, which matches any run (possibly empty).
/// Linear in the lengths: a prefix and a suffix compare. A pattern stored
/// before [`validate`] refused it reads the same way — a later `*` or a
/// `%u` not at the start is literal text.
pub fn admits(pattern: &str, role: &str, id: &str) -> bool {
    match pattern.strip_prefix(USER) {
        Some(rest) => id
            .strip_prefix(role)
            .is_some_and(|tail| rest_admits(rest, tail)),
        None => rest_admits(pattern, id),
    }
}

/// What follows a pattern's leading `%u` (or a whole pattern without one)
/// admits `id`: literal text, except its first `*`.
fn rest_admits(rest: &str, id: &str) -> bool {
    match rest.split_once('*') {
        None => id == rest,
        Some((head, tail)) => {
            id.len() >= head.len() + tail.len() && id.starts_with(head) && id.ends_with(tail)
        }
    }
}

/// The pattern stands for one id: no `*`, no leading `%u`.
pub fn is_literal(pattern: &str) -> bool {
    !pattern.contains('*') && !pattern.starts_with(USER)
}

/// For a pattern with a leading `%u`: every role name `N` for which
/// [`admits`]`(pattern, N, id)` — `id`'s prefixes, at character
/// boundaries, whose remainder the rest of the pattern admits. At most one
/// when the rest holds no `*`; at most one per character of `id` otherwise.
/// Nothing for a pattern without the placeholder.
pub fn role_candidates<'a>(pattern: &'a str, id: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    let rest = pattern.strip_prefix(USER);
    id.char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(id.len()))
        .filter(move |&i| rest.is_some_and(|rest| rest_admits(rest, &id[i..])))
        .map(move |i| &id[..i])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each row: a pattern, the role it is checked for, the ids it admits
    /// and ones it does not.
    #[test]
    fn a_pattern_admits_exactly_its_ids() {
        for (pattern, role, yes, no) in [
            (
                "dev-1",
                "ann",
                &["dev-1"][..],
                &["dev-10", "dev-", "Dev-1", "xdev-1", ""][..],
            ),
            (
                "dev-*",
                "ann",
                &["dev-", "dev-9", "dev-9/x"],
                &["Dev-9", "xdev-9", "dev"],
            ),
            ("*-lab", "ann", &["a-lab", "-lab"], &["a-lab2", "lab"]),
            ("a*z", "ann", &["az", "a1z", "a-z-z"], &["a1", "z", "a"]),
            ("ab*ba", "ann", &["abba", "ab-ba"], &["aba", "ab", "ba"]),
            ("*", "ann", &["", "x", "anything at all"], &[]),
            ("%u", "ann", &["ann"], &["anna", "an", "bob", "%u"]),
            (
                "%u/*",
                "ann",
                &["ann/1", "ann/"],
                &["anna/1", "bob/1", "ann", "%u/1"],
            ),
            (
                "%u-*-x",
                "ann",
                &["ann--x", "ann-7-x"],
                &["ann-x", "ann-7-y"],
            ),
            ("50%", "ann", &["50%"], &["50", "50%x"]),
            ("x%u", "ann", &["x%u"], &["xann"]),
            ("a**", "ann", &["a*", "ab*"], &["ab"]),
            ("é*", "ann", &["é", "éa"], &["e", "a"]),
        ] {
            for id in yes {
                assert!(
                    admits(pattern, role, id),
                    "{pattern:?} must admit {id:?} for {role}"
                );
            }
            for id in no {
                assert!(
                    !admits(pattern, role, id),
                    "{pattern:?} must not admit {id:?} for {role}"
                );
            }
        }
        // `%u` is the role the login acts as, compared literally.
        assert!(admits("%u/*", "bob", "bob/1"));
        assert!(!admits("%u/*", "Ann", "ann/1"));
    }

    #[test]
    fn a_pattern_the_grant_cannot_carry_is_refused() {
        let long = "x".repeat(MAX_LEN + 1);
        for bad in [
            "",
            long.as_str(),
            "a;b",
            "it's",
            "a\u{1f}b",
            "a\u{1e}b",
            "a\nb",
            "a\u{7f}",
            "a\u{85}",
            "a*b*",
            "**",
            "x%u",
            "%u%u",
            "%u-%u",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} was let through");
        }
        let longest = "x".repeat(MAX_LEN);
        for good in [
            "*",
            "%u",
            "%u-*",
            "%u*",
            "DVES_*",
            "a@b",
            "50%",
            "%x",
            "+admin",
            "dev/#",
            longest.as_str(),
        ] {
            assert_eq!(validate(good), Ok(()), "{good:?} was refused");
        }
    }

    #[test]
    fn a_literal_pattern_has_no_star_and_no_leading_placeholder() {
        for (pattern, literal) in [
            ("dev-1", true),
            ("50%", true),
            ("x%u", true),
            ("dev-*", false),
            ("*", false),
            ("%u", false),
            ("%u-1", false),
        ] {
            assert_eq!(is_literal(pattern), literal, "{pattern:?}");
        }
    }

    /// The role names a `%u` pattern admits an id for are exactly the
    /// prefixes [`admits`] agrees with — none for a pattern without it.
    #[test]
    fn role_candidates_are_every_name_the_pattern_admits_the_id_for() {
        let names = |pattern, id| role_candidates(pattern, id).collect::<Vec<_>>();
        assert_eq!(names("%u", "ann"), ["ann"]);
        assert_eq!(names("%u/*", "ann/b/1"), ["ann", "ann/b"]);
        assert_eq!(names("%u-phone", "ann-phone"), ["ann"]);
        assert_eq!(names("%u-phone", "ann-tablet"), Vec::<&str>::new());
        assert_eq!(names("%u*", "ab"), ["", "a", "ab"]);
        assert_eq!(names("%u/*", "é/1"), ["é"]);
        assert_eq!(names("dev-*", "dev-1"), Vec::<&str>::new());
        // A second `%u`, stored before `validate` refused it, is literal
        // text here as in `admits`.
        assert_eq!(names("%u%u", "ann%u"), ["ann"]);
        for (pattern, id) in [
            ("%u/*", "a/b/c/"),
            ("%u-*-x", "ann-1-x-2-x"),
            ("%u*", "abc"),
            ("%u", ""),
            ("%u%u", "ann%u"),
            ("%u%u*", "a%ub%u"),
        ] {
            for n in role_candidates(pattern, id) {
                assert!(
                    admits(pattern, n, id),
                    "{pattern:?} offered {n:?} for {id:?}"
                );
            }
            let all = (0..=id.len())
                .filter(|&i| id.is_char_boundary(i))
                .map(|i| &id[..i]);
            assert_eq!(
                all.filter(|n| admits(pattern, n, id)).count(),
                role_candidates(pattern, id).count(),
                "{pattern:?} {id:?}"
            );
        }
    }
}
