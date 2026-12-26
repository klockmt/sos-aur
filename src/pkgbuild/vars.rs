//! The values the PKGBUILD's top level gives its variables, as far as they can
//! be known without running it.

use std::cell::Cell;
use std::collections::HashMap;

use super::expand;
use super::lexer::Word;
use super::words::makepkg_unsets;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(String),
    Array(Vec<String>),
    /// Why it cannot be known; only matters if something downloaded uses it.
    /// Of one that may be an array, `name=x` then sets a single element.
    Unknown {
        why: String,
        array: bool,
    },
}

impl Value {
    pub fn elements(&self) -> Result<&[String], String> {
        match self {
            Self::Scalar(one) => Ok(std::slice::from_ref(one)),
            Self::Array(all) => Ok(all),
            Self::Unknown { why, .. } => Err(why.clone()),
        }
    }

    pub fn may_be_array(&self) -> bool {
        matches!(self, Self::Array(_) | Self::Unknown { array: true, .. })
    }
}

/// What is assigned: `name=word` or `name=(words)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assigned {
    Word(Word),
    Array(Vec<Word>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub index: Option<usize>,
    pub appends: bool,
    pub value: Assigned,
}

/// What one PKGBUILD may expand to, in bytes of text and of work on it. No
/// real one comes near.
const BUDGET: usize = 1 << 24;
/// What a word costs besides its text.
pub const WORD_COST: usize = 64;

#[derive(Debug, Default)]
pub struct Vars {
    values: HashMap<String, Value>,
    spent: Cell<usize>,
}

impl Vars {
    /// makepkg's own `CARCH`, which decides the arrays it reads.
    pub fn for_architecture(arch: &str) -> Self {
        let mut vars = Self::default();
        vars.set("CARCH", Value::Scalar(arch.into()));
        vars
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }

    pub fn set(&mut self, name: &str, value: Value) {
        self.values.insert(name.into(), value);
    }

    /// Counts `cost` before it is paid; an error from the budget on.
    pub fn spend(&self, cost: usize) -> Result<(), String> {
        self.spent.set(self.spent.get().saturating_add(cost));
        if self.exhausted() {
            return Err("it expands to more than any real recipe".into());
        }
        Ok(())
    }

    pub fn exhausted(&self) -> bool {
        self.spent.get() > BUDGET
    }

    pub fn assign(&mut self, assignment: &Assignment) {
        let name = &assignment.name;
        let paid = |value: Value| {
            self.spend(cost(&value))?;
            Ok(value)
        };
        let value = self.value_of(assignment).and_then(paid);
        let value = value.unwrap_or_else(|why: String| {
            let array = self.may_become_array(assignment);
            Value::Unknown { why, array }
        });
        self.set(name, value);
    }

    pub fn may_become_array(&self, assignment: &Assignment) -> bool {
        matches!(assignment.value, Assigned::Array(_))
            || assignment.index.is_some()
            || self.get(&assignment.name).is_some_and(Value::may_be_array)
    }

    fn value_of(&self, assignment: &Assignment) -> Result<Value, String> {
        let name = &assignment.name;
        let old = self.get(name);
        if assignment.appends && old.is_none() && !makepkg_unsets(name) {
            return Err(format!("${name} may be set outside the PKGBUILD"));
        }
        match &assignment.value {
            Assigned::Array(words) => {
                let new = expand::array(words, self)?;
                list_assigned(old, new, assignment)
            }
            Assigned::Word(word) => {
                let new = expand::scalar(word, self)?;
                word_assigned(old, new, assignment)
            }
        }
    }
}

/// An append copies everything the array already holds.
fn cost(value: &Value) -> usize {
    let words = value.elements().unwrap_or_default();
    words.iter().map(|word| word.len() + WORD_COST).sum()
}

/// `name=(…)` and `name+=(…)`.
fn list_assigned(
    old: Option<&Value>,
    new: Vec<String>,
    assignment: &Assignment,
) -> Result<Value, String> {
    if assignment.index.is_some() {
        return Err("an array element is not one word".into());
    }
    let mut all = match old.filter(|_| assignment.appends) {
        Some(old) => old.elements()?.to_vec(),
        None => Vec::new(),
    };
    all.extend(new);
    Ok(Value::Array(all))
}

/// `name=x`, `name+=x` and `name[1]=x`. bash writes to element 0 of an array
/// and keeps the others.
fn word_assigned(
    old: Option<&Value>,
    new: String,
    assignment: &Assignment,
) -> Result<Value, String> {
    let index = assignment.index;
    let to_element = index.is_some() || old.is_some_and(Value::may_be_array);
    if to_element {
        let all = old.map_or(Ok(&[][..]), Value::elements)?.to_vec();
        return set_element(all, index.unwrap_or(0), new, assignment.appends);
    }
    match old.filter(|_| assignment.appends) {
        Some(old) => Ok(Value::Scalar(old.elements()?.concat() + &new)),
        None => Ok(Value::Scalar(new)),
    }
}

fn set_element(
    mut all: Vec<String>,
    index: usize,
    new: String,
    appends: bool,
) -> Result<Value, String> {
    if index > all.len() {
        return Err("an array has gaps".into());
    }
    match all.get_mut(index) {
        Some(element) if appends => element.push_str(&new),
        Some(element) => *element = new,
        None => all.push(new),
    }
    Ok(Value::Array(all))
}
