//! Exact, local DNS aliases. The target goes through normal resolver selection.
//! Neither the proxy destination nor the TLS server name is rewritten here.
use super::pattern::is_localhost;
use recurse_x::{Message, Name, RData, Rcode, Record, RrClass, RrType};
use std::collections::HashMap;

const MAX_HOPS: usize = 8;
const BAD_NAME: &str = "expected an exact DNS name outside localhost";

#[derive(Default)]
pub(crate) struct Aliases(HashMap<Name, Name>);

fn name(input: &str) -> Result<Name, &'static str> {
    let text = input.strip_suffix('.').unwrap_or(input);
    if text.len() > 253
        || !text.bytes().any(|b| b.is_ascii_alphabetic())
        || !text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(BAD_NAME);
    }
    let name = Name::from_ascii(text).map_err(|_| BAD_NAME)?;
    if is_localhost(&name) {
        return Err(BAD_NAME);
    }
    Ok(name)
}

impl Aliases {
    pub(crate) fn compile(input: &HashMap<String, String>) -> Result<Self, &'static str> {
        if input.len() > 256 {
            return Err("too many DNS aliases");
        }
        let mut entries = HashMap::with_capacity(input.len());
        for (key, value) in input {
            if entries.insert(name(key)?, name(value)?).is_some() {
                return Err("duplicate DNS alias");
            }
        }
        for source in entries.keys() {
            let mut current = source;
            for _ in 0..MAX_HOPS {
                let Some(next) = entries.get(current) else {
                    break;
                };
                current = next;
            }
            if entries.contains_key(current) {
                return Err("DNS alias cycle or chain longer than 8 hops");
            }
        }
        Ok(Self(entries))
    }

    pub(crate) fn sources(&self) -> impl Iterator<Item = &Name> {
        self.0.keys()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn contains(&self, name: &Name) -> bool {
        self.0.contains_key(name)
    }

    // A forwarder cannot supply the next hop for a name owned by this table.
    // This also catches an upstream loop through a different local alias.
    pub(crate) fn reenters(&self, answers: &[Record]) -> bool {
        answers
            .iter()
            .any(|rr| matches!(&rr.rdata, RData::Cname(target) if self.contains(target)))
    }

    pub(crate) fn target(&self, mut name: Name, allowed: impl Fn(&Name) -> bool) -> Option<Name> {
        while let Some(next) = self.0.get(&name) {
            if !allowed(&name) {
                return None;
            }
            name = next.clone();
        }
        Some(name)
    }

    /// Preserve the client's question and explicitly identify each local hop.
    /// A locally produced CNAME cannot carry an upstream AD or AA assertion.
    pub(crate) fn answer(
        &self,
        request: &Message,
        allowed: impl Fn(&Name) -> bool,
        resolve: impl FnOnce(&Message) -> Message,
    ) -> Message {
        let Some(question) = request.question() else {
            return request.error_response(Rcode::FORMERR);
        };
        if question.qclass != RrClass::IN || !self.0.contains_key(&question.qname) {
            return resolve(request);
        }
        let mut query = request.clone();
        let mut records = Vec::new();
        let owner = &mut query.questions[0].qname;
        while let Some(next) = self.0.get(owner) {
            if !allowed(owner) {
                return request.error_response(Rcode::SERVFAIL);
            }
            records.push(Record {
                name: owner.clone(),
                rr_type: RrType::CNAME,
                class: RrClass::IN,
                ttl: 60,
                rdata: RData::Cname(next.clone()),
            });
            owner.clone_from(next);
            if question.qtype == RrType::CNAME {
                break;
            }
        }
        let mut reply = if question.qtype == RrType::CNAME {
            request.error_response(Rcode::NOERROR)
        } else {
            resolve(&query)
        };
        if self.reenters(&reply.answers) {
            return request.error_response(Rcode::SERVFAIL);
        }
        reply.questions.clone_from(&request.questions);
        reply.flags.ad = false;
        reply.flags.aa = false;
        if !reply.flags.tc && matches!(reply.flags.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
            records.append(&mut reply.answers);
            reply.answers = records;
        }
        reply
    }
}
