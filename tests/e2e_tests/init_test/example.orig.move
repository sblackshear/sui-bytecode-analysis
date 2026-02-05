/// A simple module with a private function.
module example::counter {
    /// A counter struct.
    public struct Counter has drop {
        value: u64,
    }

    /// Private function to create a counter - can only be called from within the module.
    fun create_counter(): Counter {
        Counter { value: 42 }
    }

    /// Public getter for the counter value.
    public fun get_value(c: &Counter): u64 {
        c.value
    }

    /// Public function to increment the counter.
    public fun increment(c: &mut Counter) {
        c.value = c.value + 1;
    }
}
