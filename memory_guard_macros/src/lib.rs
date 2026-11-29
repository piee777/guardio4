use proc_macro::TokenStream;
use quote::quote;
use syn::{Fields, Ident, ItemStruct, Type, parse_macro_input};

/// Procedural attribute macro `#[protected]`
///
/// Decorates POD structs, automatically transforming them into a heap-encrypted,
/// memory-locked, and hardware-shielded container with transparent scoped access.
///
/// # Rigorous Safety & Soundness Requirements:
/// - Struct must have named fields (`{ ... }`).
/// - Struct must not have generic type parameters (guaranteeing fixed, deterministic layout).
/// - Struct must not be empty.
/// - Struct fields must NOT be references (`&T`), raw pointers (`*const T`, `*mut T`),
///   trait objects, or function pointers.
/// - Struct must contain **ZERO uninitialized padding bytes** under `#[repr(C)]`.
///   The macro injects a compile-time assertion that `size_of::<Struct>() == sum of field sizes`.
/// - All field types must implement `crate::ProtectedValue`.
#[proc_macro_attribute]
pub fn protected(_args: TokenStream, input: TokenStream) -> TokenStream {
    let input_struct = parse_macro_input!(input as ItemStruct);
    let struct_name = &input_struct.ident;
    let vis = &input_struct.vis;

    // Reject generic type parameters to prevent variable alignment or uninitialized layout issues
    if !input_struct.generics.params.is_empty() {
        return syn::Error::new_spanned(
            &input_struct.generics,
            "#[protected] does not support generic parameters to prevent variable alignment and uninitialized padding issues",
        )
        .to_compile_error()
        .into();
    }

    // Extract named fields
    let fields = match &input_struct.fields {
        Fields::Named(named) => &named.named,
        _ => {
            return syn::Error::new_spanned(
                &input_struct,
                "#[protected] only supports structs with named fields",
            )
            .to_compile_error()
            .into();
        }
    };

    if fields.is_empty() {
        return syn::Error::new_spanned(
            &input_struct,
            "#[protected] requires at least one named field",
        )
        .to_compile_error()
        .into();
    }

    // Audit fields: Reject references, raw pointers, trait objects, and bare functions
    for f in fields {
        match &f.ty {
            Type::Reference(_) => {
                return syn::Error::new_spanned(
                    &f.ty,
                    "#[protected] error: References (&T) are prohibited in protected structs to prevent lifetime escape and dangling pointer hazards",
                )
                .to_compile_error()
                .into();
            }
            Type::Ptr(_) => {
                return syn::Error::new_spanned(
                    &f.ty,
                    "#[protected] error: Raw pointers (*const T, *mut T) are prohibited in protected structs to prevent memory safety violations",
                )
                .to_compile_error()
                .into();
            }
            Type::BareFn(_) => {
                return syn::Error::new_spanned(
                    &f.ty,
                    "#[protected] error: Bare function pointers are prohibited in protected structs",
                )
                .to_compile_error()
                .into();
            }
            Type::TraitObject(_) => {
                return syn::Error::new_spanned(
                    &f.ty,
                    "#[protected] error: Dynamic trait objects are prohibited in protected structs",
                )
                .to_compile_error()
                .into();
            }
            _ => {}
        }
    }

    let field_definitions = fields.iter().map(|f| {
        let f_vis = &f.vis;
        let f_name = &f.ident;
        let f_type = &f.ty;
        quote! {
            #f_vis #f_name: #f_type,
        }
    });

    let field_names: Vec<_> = fields.iter().map(|f| &f.ident).collect();
    let field_types: Vec<_> = fields.iter().map(|f| &f.ty).collect();

    let data_struct_name = Ident::new(&format!("{}Data", struct_name), struct_name.span());

    let expanded = quote! {
        /// Inner raw representation for memory packing and encryption
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq)]
        #vis struct #data_struct_name {
            #(#field_definitions)*
        }

        // Rigorous compile-time representation verification contract:
        // 1. Assert all field types implement ProtectedValue.
        // 2. Assert the struct has ZERO uninitialized padding bytes under repr(C).
        const _: () = {
            fn assert_field_implements_protected<V: ::memory_guard::ProtectedValue>() {}
            fn assert_all_fields_protected() {
                #(
                    assert_field_implements_protected::<#field_types>();
                )*
            }

            let total_field_size = 0 #( + std::mem::size_of::<#field_types>() )*;
            assert!(
                std::mem::size_of::<#data_struct_name>() == total_field_size,
                "#[protected] soundness rejection: Struct contains uninitialized padding bytes! MemoryGuard prohibits structs with padding to prevent information leakage and UB."
            );
        };

        // SAFETY CONTRACT FOR #data_struct_name:
        // 1. Padding: The compile-time assertion above verifies size_of::<Self>() == sum of field sizes,
        //    guaranteeing zero uninitialized padding bytes under #[repr(C)].
        // 2. Deserialization: Field-by-field deserialization delegates to each field's ProtectedValue::from_slice(),
        //    guaranteeing that any invalid representation in any field rejects the entire struct with an error.
        // 3. Lifetime & Concurrency: All fields implement ProtectedValue, guaranteeing 'static, Send, Sync, and Copy.
        // 4. Memory Isolation: The macro rejects references and pointers, ensuring no pointers reference external memory.
        unsafe impl ::memory_guard::ProtectedValue for #data_struct_name {
            fn copy_to_slice(&self, dest: &mut [u8]) {
                assert_eq!(
                    dest.len(),
                    std::mem::size_of::<Self>(),
                    "Destination slice length must match size of struct"
                );
                let mut offset = 0;
                #(
                    let field_size = std::mem::size_of::<#field_types>();
                    self.#field_names.copy_to_slice(&mut dest[offset..offset + field_size]);
                    offset += field_size;
                )*
            }

            fn from_slice(src: &[u8]) -> Result<Self, ::memory_guard::SecurityError> {
                if src.len() != std::mem::size_of::<Self>() {
                    return Err(::memory_guard::SecurityError::InvalidRepresentation(format!(
                        "Source slice length {} does not match size of struct {}",
                        src.len(),
                        std::mem::size_of::<Self>()
                    )));
                }
                let mut offset = 0;
                #(
                    let #field_names = {
                        let field_size = std::mem::size_of::<#field_types>();
                        let field_slice = &src[offset..offset + field_size];
                        offset += field_size;
                        <#field_types as ::memory_guard::ProtectedValue>::from_slice(field_slice)?
                    };
                )*
                Ok(Self {
                    #(#field_names),*
                })
            }
        }

        /// Transparent, heap-encrypted, split-key secure container
        #vis struct #struct_name {
            container: ::memory_guard::ProtectedMemory<#data_struct_name>,
        }

        impl #struct_name {
            /// Constructs the struct, immediately encrypting fields into locked physical RAM
            #vis fn new(#(#field_names: #field_types),*) -> Result<Self, ::memory_guard::SecurityError> {
                let data = #data_struct_name {
                    #(#field_names),*
                };
                Ok(Self {
                    container: ::memory_guard::ProtectedMemory::new(data)?,
                })
            }

            /// Constructs the struct with a specific memory locking policy
            #vis fn with_policy(#(#field_names: #field_types),*, policy: ::memory_guard::LockPolicy) -> Result<Self, ::memory_guard::SecurityError> {
                let data = #data_struct_name {
                    #(#field_names),*
                };
                Ok(Self {
                    container: ::memory_guard::ProtectedMemory::with_policy(data, policy)?,
                })
            }

            /// Scoped read access with automatic volatile wiping on exit
            #vis fn with_read<R, F: FnOnce(&#data_struct_name) -> R>(&self, f: F) -> Result<R, ::memory_guard::SecurityError> {
                self.container.with_read(f)
            }

            /// Scoped read access with a non-dereferenceable `SecretView`, mitigating RSK-01 plaintext copy escapes.
            #vis fn with_secret_view<R, F: FnOnce(&::memory_guard::SecretView<'_, #data_struct_name>) -> R>(
                &self,
                f: F,
            ) -> Result<R, ::memory_guard::SecurityError> {
                self.container.with_secret_view(f)
            }

            /// Returns the active keystore backend of this protected container.
            #vis fn backend(&self) -> ::memory_guard::KeyStoreBackend {
                self.container.backend()
            }

            /// Scoped write access with dynamic re-keying and volatile wiping on exit
            #vis fn with_write<R, F: FnOnce(&mut #data_struct_name) -> R>(&mut self, f: F) -> Result<R, ::memory_guard::SecurityError> {
                self.container.with_write(f)
            }

            /// Rotates the ChaCha20-Poly1305 encryption key and nonce, re-encrypting ciphertext in RAM
            #vis fn rotate(&mut self) -> Result<(), ::memory_guard::SecurityError> {
                self.container.rotate()
            }

            /// Returns raw heap ciphertext bytes (simulates memory dump inspection)
            #vis fn raw_heap_bytes(&self) -> Vec<u8> {
                self.container.raw_heap_bytes()
            }

            /// Wraps into an Arc<ConcurrentProtected<...>> for multi-threaded sharing
            #vis fn into_shared(self) -> std::sync::Arc<::memory_guard::ConcurrentProtected<#data_struct_name>> {
                std::sync::Arc::new(::memory_guard::ConcurrentProtected::from_protected(self.container))
            }
        }
    };

    TokenStream::from(expanded)
}

/// Derive macro `#[derive(Protected)]`
/// Automatically implements ProtectExt for POD structs.
#[proc_macro_derive(Protected)]
pub fn derive_protected(input: TokenStream) -> TokenStream {
    let input_struct = parse_macro_input!(input as ItemStruct);
    let struct_name = &input_struct.ident;

    let expanded = quote! {
        impl crate::ProtectExt for #struct_name {}
    };

    TokenStream::from(expanded)
}
