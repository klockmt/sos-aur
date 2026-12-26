//! The values the PKGBUILD's top level gives its variables, as far as they can
//! be known without running it.

use std::collections::HashMap;

use super::expand;
use super::lexer::Word;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(String),
    Array(Vec<String>),
    /// Why it cannot be known; only matters if something downloaded uses it.
    Unknown(String),
}

impl Value {
    pub fn elements(&self) -> Result<&[String], String> {
        match self {
            Self::Scalar(one) => Ok(std::slice::from_ref(one)),
            Self::Array(all) => Ok(all),
            Self::Unknown(why) => Err(why.clone()),
        }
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

#[derive(Debug, Default)]
pub struct Vars(HashMap<String, Value>);

impl Vars {
    /// makepkg's own `CARCH`, which decides the arrays it reads.
    pub fn for_architecture(arch: &str) -> Self {
        let mut vars = Self::default();
        vars.set("CARCH", Value::Scalar(arch.into()));
        vars
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    pub fn set(&mut self, name: &str, value: Value) {
        self.0.insert(name.into(), value);
    }

    pub fn assign(&mut self, assignment: &Assignment) {
        let name = &assignment.name;
        let value = self.value_of(assignment).unwrap_or_else(Value::Unknown);
        self.set(name, value);
    }

    fn value_of(&self, assignment: &Assignment) -> Result<Value, String> {
        let old = self.get(&assignment.name);
        let new = match &assignment.value {
            Assigned::Word(word) => Value::Scalar(expand::scalar(word, self)?),
            Assigned::Array(words) => Value::Array(expand::array(words, self)?),
        };
        if let Some(index) = assignment.index {
            return set_element(old, index, new);
        }
        if !assignment.appends {
            return Ok(new);
        }
        match old {
            None => Ok(new),
            Some(old) => append(old, new),
        }
    }
}

fn append(old: &Value, new: Value) -> Result<Value, String> {
    if let (Value::Scalar(old), Value::Scalar(new)) = (old, &new) {
        return Ok(Value::Scalar(format!("{old}{new}")));
    }
    let mut all = old.elements()?.to_vec();
    all.extend_from_slice(new.elements()?);
    Ok(Value::Array(all))
}

fn set_element(old: Option<&Value>, index: usize, new: Value) -> Result<Value, String> {
    let mut all = old.map_or(Ok(&[][..]), Value::elements)?.to_vec();
    let [one] = new.elements()? else {
        return Err("an array element is not one word".into());
    };
    if index > all.len() {
        return Err("an array has gaps".into());
    }
    match all.get_mut(index) {
        Some(element) => element.clone_from(one),
        None => all.push(one.clone()),
    }
    Ok(Value::Array(all))
}
