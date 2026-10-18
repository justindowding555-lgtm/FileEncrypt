use glib::variant::ToVariant;

#[test]
fn variant_string_iterator_keeps_borrowed_utf8_strings_in_both_directions() {
    let strings = vec!["first", "雪", "last"];
    let variant = strings.to_variant();
    for _ in 0..100 {
        let mut iter = variant.array_iter_str().unwrap();
        assert_eq!(iter.next(), Some("first"));
        assert_eq!(iter.next_back(), Some("last"));
        assert_eq!(iter.next(), Some("雪"));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);
    }
}

#[test]
fn current_glib_macros_keep_clone_captures_working() {
    let value = std::rc::Rc::new(37);
    let captured = glib::clone!(
        #[strong]
        value,
        move || *value
    );
    assert_eq!(captured(), 37);
    assert_eq!(std::rc::Rc::strong_count(&value), 2);
}

// Compile the GTK derive and GLib attribute entry points without opening a
// native window or initializing GTK, so CI does not require a display server.
mod template {
    use glib::subclass::prelude::*;
    use gtk::subclass::prelude::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/fileencrypt/dependency-test/template.ui")]
    pub struct Template;

    #[glib::object_subclass]
    impl ObjectSubclass for Template {
        const NAME: &'static str = "FileEncryptDependencyTest";
        type Type = super::DependencyTemplate;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for Template {}
    impl WidgetImpl for Template {}
    impl ContainerImpl for Template {}
    impl BoxImpl for Template {}
}

glib::wrapper! {
    pub struct DependencyTemplate(ObjectSubclass<template::Template>)
        @extends gtk::Widget, gtk::Container, gtk::Box;
}

#[test]
fn current_gtk_template_derives_compile_without_a_display() {
    let _ = std::any::TypeId::of::<DependencyTemplate>();
}

// Exercise the exact channel helper copied into the verified Tao patch.
#[path = "../../scripts/patches/tao-glib-channel.rs"]
mod tao_channel;
