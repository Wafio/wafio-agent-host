//! Derives the names the kernel must never shed, and the hashes of the file names of kill policies.

#[cfg(test)]
mod tests {
    use wafio_host_bpf::abi;
    use wafio_host_model::trace;

    /// The two crates cannot share the bits: neither may depend on the other.
    #[test]
    fn keep_bits_equal_those_of_the_kernel() {
        assert_eq!(
            [trace::KEEP_NAME, trace::KEEP_DIRECTORY, trace::KEEP_WRITE],
            [abi::KEEP_NAME, abi::KEEP_DIRECTORY, abi::KEEP_WRITE]
        );
    }
}
