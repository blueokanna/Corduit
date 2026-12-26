//! Field numbers follow the message descriptors in tieba-proto.js (80dbf06a).
//! Only descend through the finite schema below. Unknown payloads stay opaque.

#[derive(Clone, Copy)]
pub(super) enum Node {
    ForumPage,
    FeedAd,
    Bid,
    PostPage,
    PostList,
    Personalized(bool),
    ThreadList,
    TabList,
    Forum,
    Banner,
    BidBanner,
    PostBanner,
    App,
    PostAd,
    LiveAd,
    Thread(bool),
    Activity,
    Page,
    Layout,
    Feed,
    Pair,
    Post,
    FirstFloor,
    Live,
    Number,
    Text,
}

enum Field {
    Unknown,
    Visit(Node),
    Remove(Node),
    // These fields select their enclosing thread or feed for removal.
    Presence(Node),
    Propagate(Node),
    Integer,
    Nonzero,
    String,
    Key,
    Value,
}

fn field(node: Node, number: u32) -> Field {
    use Field::*;
    use Node::*;
    match (node, number) {
        (ForumPage, 2) => Visit(Forum),
        (ForumPage, 7) => Visit(Thread(false)),
        (ForumPage, 23) => Visit(Activity),
        (ForumPage, 116) => Remove(Text),
        (ForumPage, 126) => Visit(Page),
        (Forum, 33) | (ThreadList, 3) | (Personalized(_), 9) => Visit(Banner),
        (Page, 2) => Visit(Layout),
        (Layout, 2) => Propagate(Feed),
        (Feed, 5) => Propagate(Pair),
        (Pair, 1) => Key,
        (Pair, 2) => Value,
        (Activity, 13) | (Live, 1) => Nonzero,
        (FeedAd, 1..=4) | (TabList, 10) | (Banner | BidBanner | PostBanner, 1) => Visit(App),
        (Bid, 1) => Visit(BidBanner),
        (BidBanner, 5) => Remove(App),
        (PostPage, 12) => Visit(PostBanner),
        (PostPage, 55) => Visit(Live),
        (PostPage, 6) => Visit(Post),
        (PostList, 6) => Visit(FirstFloor),
        (Post, 54) => Remove(Number),
        (Post | FirstFloor, 67) => Remove(Text),
        (PostBanner, 5) => Visit(PostAd),
        (App | PostAd, 30) => Remove(Number),
        (PostAd, 38) => Remove(LiveAd),
        (Personalized(video), 2) => Visit(Thread(video)),
        (Personalized(_), 17) => Remove(Text),
        (Thread(_), 113) => Presence(Number),
        (Thread(true), 79) => Presence(Text),
        (Thread(false), 79) => Visit(Text),
        (LiveAd, 1) => Visit(Number),
        (Number, 1) => Integer,
        (Text, 1) => String,
        _ => Unknown,
    }
}

fn varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut n = 0;
    for shift in (0..=63).step_by(7) {
        let b = *bytes.get(*pos)?;
        if shift == 63 && b > 1 {
            return None;
        }
        *pos += 1;
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            return Some(n);
        }
    }
    None
}

fn write_length(dest: &mut [u8], mut len: usize) -> Option<usize> {
    for (i, b) in dest.iter_mut().enumerate() {
        *b = (len as u8 & 127) | if len >= 128 { 128 } else { 0 };
        len >>= 7;
        if len == 0 {
            return Some(i + 1);
        }
    }
    None
}

// Reads always advance by the original field length. Each write ends at or
// before the read cursor. Only shortened messages get a new length prefix.
// The flag marks a matching message for its caller (e.g. a live feed card).
fn compact(bytes: &mut [u8], node: Node, envelope: bool) -> Option<(usize, bool)> {
    let (mut read, mut write) = (0, 0);
    let (mut matched, mut key, mut value) = (false, false, false);
    while read < bytes.len() {
        let start = read;
        let tag = u32::try_from(varint(bytes, &mut read)?).ok()?;
        let number = tag >> 3;
        if number == 0 {
            return None;
        }
        let action = if envelope {
            if number == 2 {
                Field::Visit(node)
            } else {
                Field::Unknown
            }
        } else {
            field(node, number)
        };
        let mut end;
        match tag & 7 {
            0 => {
                let n = varint(bytes, &mut read)?;
                match action {
                    Field::Nonzero => matched = n != 0,
                    Field::Integer | Field::Unknown => (),
                    _ => return None,
                }
                end = read;
            }
            wire @ (1 | 5) if matches!(action, Field::Unknown) => {
                read = read.checked_add(if wire == 1 { 8 } else { 4 })?;
                if read > bytes.len() {
                    return None;
                }
                end = read;
            }
            2 => {
                let prefix = read;
                let len = usize::try_from(varint(bytes, &mut read)?).ok()?;
                let data = read;
                read = data.checked_add(len)?;
                let child = bytes.get_mut(data..read)?;
                end = read;
                match action {
                    Field::Unknown => (),
                    Field::Integer | Field::Nonzero => return None,
                    Field::String | Field::Key | Field::Value => {
                        let s = std::str::from_utf8(child).ok()?;
                        match action {
                            Field::Key => key = s == "is_live_card",
                            Field::Value => value = s == "1",
                            _ => (),
                        }
                    }
                    Field::Visit(next)
                    | Field::Remove(next)
                    | Field::Presence(next)
                    | Field::Propagate(next) => {
                        let (size, selected) = compact(child, next, false)?;
                        match action {
                            Field::Remove(_) => continue,
                            Field::Presence(_) => matched = true,
                            Field::Propagate(_) => matched |= selected,
                            Field::Visit(_) if selected => continue,
                            _ => (),
                        }
                        if size != len {
                            let dest = prefix + write_length(&mut bytes[prefix..data], size)?;
                            if dest != data {
                                bytes.copy_within(data..data + size, dest);
                            }
                            end = dest + size;
                        }
                    }
                }
            }
            // Groups and invalid wire types leave the entire response intact.
            _ => return None,
        }
        if write != start {
            bytes.copy_within(start..end, write);
        }
        write += end - start;
    }
    Some((write, matched || (key && value)))
}

pub(super) fn filter(body: &mut [u8], node: Node) -> Option<usize> {
    let (size, _) = compact(body, node, true)?;
    (size < body.len()).then_some(size)
}
