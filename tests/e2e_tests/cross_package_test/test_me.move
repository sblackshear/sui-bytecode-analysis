/// Test module that depends on the library stub.
module test_me::vault_tests {
    use library::vault::{Self, Vault};

    #[test]
    fun test_default_vault_has_correct_secret() {
        let vault = vault::new();
        // The default secret is 12345
        assert!(vault::check_secret(&vault, 12345), 0);
    }

    #[test]
    fun test_custom_vault_with_test_helper() {
        // Use the test_only helper exposed by the stub
        let vault = vault::create_vault_for_testing(99999);
        assert!(vault::check_secret(&vault, 99999), 1);
    }

    #[test]
    fun test_wrong_secret_fails() {
        // This test verifies that wrong secrets are rejected
        let vault = vault::new();
        assert!(!vault::check_secret(&vault, 0), 2);
    }
}
