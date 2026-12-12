defmodule Teals.MLDSA65Test do
  use ExUnit.Case, async: true

  alias Teals.MLDSA65

  @message <<"assertion/1", 0, 255, 0, "payload">>

  test "Wycheproof ML-DSA-65 accepts the empty context only" do
    dir = Path.expand("../fixtures/mldsa65", __DIR__)
    public = File.read!(Path.join(dir, "public.bin"))
    empty = File.read!(Path.join(dir, "tc2.sig"))
    other = File.read!(Path.join(dir, "tc3.sig"))
    assert :ok = MLDSA65.verify(public, "Hello world", empty)
    assert {:error, :invalid_signature} = MLDSA65.verify(public, "Hello world", other)
  end

  test "Node.js (OpenSSL) independently verifies fresh detached signatures" do
    {:ok, key, _} = MLDSA65.generate_key()
    {:ok, public} = MLDSA65.public_key(key)

    # Wrap the raw public key in RFC 9881 SubjectPublicKeyInfo for OpenSSL.
    verifier = """
    const { verify } = require("node:crypto");
    const [raw, message, signature] = process.argv.slice(1).map(s => Buffer.from(s, "base64"));
    const header = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
    const key = { key: Buffer.concat([header, raw]), format: "der", type: "spki" };
    process.exitCode = verify(null, message, key, signature) ? 0 : 1;
    """

    for message <- [@message, <<>>] do
      {:ok, signature} = MLDSA65.sign(key, message)
      args = Enum.map([public, message, signature], &Base.encode64/1)
      assert {_, 0} = System.cmd("node", ["-e", verifier | args], stderr_to_stdout: true)
    end
  end

  test "a reloaded signing key works with the original raw public key" do
    {:ok, key, der} = MLDSA65.generate_key()
    assert is_reference(key)
    assert byte_size(der) == 54
    assert {:ok, public} = MLDSA65.public_key(key)
    assert byte_size(public) == 1952
    assert {:ok, loaded} = MLDSA65.load_key(der)
    assert {:ok, ^public} = MLDSA65.public_key(loaded)

    for message <- [<<>>, @message, :binary.copy(<<0, 255>>, 65_537)] do
      assert {:ok, signature} = MLDSA65.sign(loaded, message)
      assert byte_size(signature) == 3309
      assert :ok = MLDSA65.verify(public, message, signature)
    end
  end

  test "a handle can be shared by concurrent signers" do
    {:ok, key, _} = MLDSA65.generate_key()
    {:ok, public} = MLDSA65.public_key(key)

    results =
      Task.async_stream(1..8, fn i ->
        message = <<i, @message::binary>>
        {:ok, signature} = MLDSA65.sign(key, message)
        MLDSA65.verify(public, message, signature)
      end)

    assert Enum.to_list(results) == List.duplicate({:ok, :ok}, 8)
  end

  test "rejects changed messages, wrong keys and malformed signatures" do
    {:ok, key, _} = MLDSA65.generate_key()
    {:ok, other, _} = MLDSA65.generate_key()
    {:ok, public} = MLDSA65.public_key(key)
    {:ok, wrong} = MLDSA65.public_key(other)
    {:ok, signature} = MLDSA65.sign(key, @message)
    <<first, rest::binary>> = signature

    assert {:error, :invalid_signature} = MLDSA65.verify(wrong, @message, signature)
    assert {:error, :invalid_signature} = MLDSA65.verify(public, "assertion/1", signature)
    assert {:error, :invalid_signature} = MLDSA65.verify(public, @message <> <<0>>, signature)

    for bad <- [<<Bitwise.bxor(first, 1), rest::binary>>, rest, signature <> <<0>>, <<>>, nil] do
      assert {:error, :invalid_signature} = MLDSA65.verify(public, @message, bad)
    end

    assert :ok = MLDSA65.verify(public, @message, signature)
  end

  test "rejects foreign handles, invalid DER and non-binary inputs" do
    {:ok, key, der} = MLDSA65.generate_key()
    {:ok, public} = MLDSA65.public_key(key)

    for bad <- [make_ref(), public, der, nil] do
      assert {:error, :invalid_signing_key} = MLDSA65.sign(bad, @message)
      assert {:error, :invalid_signing_key} = MLDSA65.public_key(bad)
    end

    <<header::binary-size(4), 0, rest::binary>> = der
    wrong_version = <<header::binary, 1, rest::binary>>
    bare_seed = binary_part(der, 22, 32)

    for bad <- [nil, <<0::432>>, binary_part(der, 0, 53), der <> <<0>>, bare_seed, wrong_version] do
      assert {:error, :invalid_private_key} = MLDSA65.load_key(bad)
    end

    for bad <- [nil, [@message], <<1::1>>] do
      assert {:error, :invalid_message} = MLDSA65.sign(key, bad)
      assert {:error, :invalid_message} = MLDSA65.verify(public, bad, <<>>)
      assert {:error, :invalid_public_key} = MLDSA65.verify(bad, @message, <<>>)
    end

    assert {:ok, _} = MLDSA65.sign(key, @message)
  end

  test "Ed25519 keys and signatures cannot select another algorithm" do
    pem = File.read!(Path.expand("../fixtures/identity/ed25519/key.pem", __DIR__))
    [{_, der, _}] = :public_key.pem_decode(pem)
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    signature = :crypto.sign(:eddsa, :none, @message, [private, :ed25519])
    assert {:error, :invalid_private_key} = MLDSA65.load_key(der)
    assert {:error, :invalid_private_key} = MLDSA65.load_key(private)
    assert {:error, :invalid_public_key} = MLDSA65.verify(public, @message, signature)

    {:ok, key, _} = MLDSA65.generate_key()
    {:ok, raw} = MLDSA65.public_key(key)
    assert {:error, :invalid_signature} = MLDSA65.verify(raw, @message, signature)
  end
end
