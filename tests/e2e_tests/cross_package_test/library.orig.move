/// A library module with internal state management.
module library::vault {
    /// A vault that stores a secret value.
    public struct Vault has drop {
        secret: u64,
    }

    /// Private function to create a vault with a specific secret.
    fun create_vault(secret: u64): Vault {
        Vault { secret }
    }

    /// Public function to create a vault with a default secret.
    public fun new(): Vault {
        create_vault(12345)
    }

    /// Public function to check if the secret matches.
    public fun check_secret(vault: &Vault, guess: u64): bool {
        vault.secret == guess
    }
}
