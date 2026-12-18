// Embedded in the same nonce-protected closure as the rest of the client.
export const PASSKEY_SCRIPT = String.raw`
  const supportsPasskeys = window.isSecureContext && window.PublicKeyCredential &&
    PublicKeyCredential.parseCreationOptionsFromJSON && PublicKeyCredential.parseRequestOptionsFromJSON &&
    PublicKeyCredential.prototype.toJSON;
  byId("passkeyLogin").hidden = !supportsPasskeys;
  byId("passkeyAdd").hidden = !supportsPasskeys;
  byId("passkeyUnsupported").hidden = !!supportsPasskeys;

  function passkeyApi(path, data = {}) {
    return api("/api/passkeys/" + path, { method: "POST", body: JSON.stringify(data) });
  }

  async function usePasskey(register, data) {
    const path = register ? "register/" : "login/";
    const ticket = await passkeyApi(path + "options", data);
    let credential;
    try {
      credential = register
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(ticket.options) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(ticket.options) });
    } catch (error) {
      throw new Error(t(error.name === "InvalidStateError" ? "passkeyExists" : "passkeyCancelled"));
    }
    if (!credential) throw new Error(t("passkeyCancelled"));
    await passkeyApi(path + "verify", { id: ticket.id, credential: credential.toJSON() });
  }

  async function loadPasskeys() {
    const list = byId("passkeyList");
    list.replaceChildren();
    const { keys } = await passkeyApi("list");
    if (!keys.length) list.textContent = t("passkeyEmpty");
    for (const key of keys) {
      const row = document.createElement("div");
      row.className = "row";
      const label = document.createElement("span");
      label.className = "spacer";
      const when = new Date(key.lastUsedAt || key.createdAt).toLocaleString(currentLang);
      label.textContent = "#" + key.id + " · " + t(key.lastUsedAt ? "passkeyUsed" : "passkeyAdded") + " " + when;
      const remove = document.createElement("button");
      remove.className = "btn btn-secondary";
      remove.textContent = t("delete");
      remove.dataset.action = "remove-passkey";
      remove.dataset.id = String(key.id);
      row.append(label, remove);
      list.append(row);
    }
  }

  function managePasskey(id, source) {
    openAction({
      title: t(id ? "passkeyRemove" : "passkeyAdd"),
      description: t(id ? "passkeyRemoveDetail" : "passkeyInfo"),
      danger: !!id,
      fields: [{ name: "confirmPassword", label: t("currentPassword"), type: "password", autocomplete: "current-password" }],
      onConfirm: async ({ confirmPassword }) => {
        if (id) await passkeyApi("remove", { id, confirmPassword });
        else await usePasskey(true, { confirmPassword });
        closeAction();
        await loadPasskeys();
      }
    }, source);
  }
`;
