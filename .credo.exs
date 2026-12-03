%{
  configs: [
    %{
      name: "default",
      files: %{included: ["bench/", "lib/", "test/", "config/", "mix.exs"]},
      strict: true
    }
  ]
}
