//! Source port of ui.RestartOptionsTest.
use kibo::ui::ui_scale::without_own_scale;
#[test]
fn remove_only_the_packaged_scale() {
    assert_eq!(
        without_own_scale(Some(
            "-Dfoo=1 -Dsun.java2d.uiScale=2 -Dopensuite.scaled=2 -Xmx900m"
        )),
        "-Dfoo=1 -Xmx900m"
    );
    assert_eq!(
        without_own_scale(Some("-Dsun.java2d.uiScale=1.5 -Dopensuite.scaled=1.5")),
        ""
    );
}
#[test]
fn keep_the_users_override() {
    assert_eq!(
        without_own_scale(Some("-Dsun.java2d.uiScale=2")),
        "-Dsun.java2d.uiScale=2"
    );
    assert_eq!(without_own_scale(None), "");
}
