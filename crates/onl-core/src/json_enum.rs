/// Implements `Serialize` (as a number, matching the original .NET wire format) and
/// `Deserialize` (accepting either the name in any case or the number) for a C-like enum.
///
/// The enum must be `#[repr(i64)]` and `Copy`.
#[macro_export]
macro_rules! impl_json_enum {
    ($ty:ty { $($variant:ident = $value:expr),+ $(,)? }) => {
        impl ::serde::Serialize for $ty {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_i64(*self as i64)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct EnumVisitor;
                impl<'de> ::serde::de::Visitor<'de> for EnumVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut ::std::fmt::Formatter) -> ::std::fmt::Result {
                        write!(f, concat!("a name or number for ", stringify!($ty)))
                    }

                    fn visit_i64<E: ::serde::de::Error>(self, v: i64) -> Result<$ty, E> {
                        match v {
                            $($value => Ok(<$ty>::$variant),)+
                            _ => Err(E::custom(format!("{} is not a valid {}", v, stringify!($ty)))),
                        }
                    }

                    fn visit_u64<E: ::serde::de::Error>(self, v: u64) -> Result<$ty, E> {
                        self.visit_i64(v as i64)
                    }

                    fn visit_str<E: ::serde::de::Error>(self, v: &str) -> Result<$ty, E> {
                        let t = v.trim();
                        $(
                            if t.eq_ignore_ascii_case(stringify!($variant)) {
                                return Ok(<$ty>::$variant);
                            }
                        )+
                        if let Ok(n) = t.parse::<i64>() {
                            return self.visit_i64(n);
                        }
                        Err(E::custom(format!("'{}' is not a valid {}", v, stringify!($ty))))
                    }
                }
                deserializer.deserialize_any(EnumVisitor)
            }
        }
    };
}
