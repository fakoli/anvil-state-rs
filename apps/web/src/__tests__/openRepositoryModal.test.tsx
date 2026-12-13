import { act, fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AnvilApiClient } from "../api/client";
import type { FilesystemBrowseResponseV2, RepositoryOpenResponseV2 } from "../api/schema.generated";
import { OpenRepositoryModal } from "../components/OpenRepositoryModal";

function pendingRequest<T>() {
  let resolve!: (response: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((success, failure) => {
    resolve = success;
    reject = failure;
  });
  return { promise, resolve, reject };
}

function browser(client: AnvilApiClient, open = true) {
  return <OpenRepositoryModal open={open} client={client} onClose={vi.fn()} onOpened={vi.fn()} />;
}

const pathInput = () => screen.getByLabelText<HTMLInputElement>("Workspace path");
const browseButton = () => screen.getByRole<HTMLButtonElement>("button", { name: "Browse" });

describe("Workspace browser requests", () => {
  it("keeps the operator's path and filter when the initial browse returns during typing", async () => {
    const client = new AnvilApiClient();
    const initial = pendingRequest<FilesystemBrowseResponseV2>();
    const browse = vi.spyOn(client, "browseFilesystem")
      .mockReturnValueOnce(initial.promise)
      .mockResolvedValueOnce({ current_path: "/projects/delta" });
    render(browser(client));
    fireEvent.change(pathInput(), { target: { value: "/projects/de" } });
    fireEvent.change(screen.getByLabelText("Filter directories"), { target: { value: "test" } });
    await act(async () => initial.resolve({ current_path: "/projects" }));
    expect(pathInput().value).toBe("/projects/de");
    expect(browseButton().disabled).toBe(false);
    expect(screen.getByLabelText<HTMLInputElement>("Filter directories").value).toBe("test");
    fireEvent.change(pathInput(), { target: { value: pathInput().value + "lta" } });
    await act(async () => {
      fireEvent.click(browseButton());
    });
    expect(browse.mock.calls[1]?.[0]).toBe("/projects/delta");
    expect(screen.getByLabelText<HTMLInputElement>("Filter directories").value).toBe("");
  });

  it("keeps a newer directory and reports current errors after superseding a slow browse", async () => {
    const client = new AnvilApiClient();
    const slow = pendingRequest<FilesystemBrowseResponseV2>();
    const browse = vi.spyOn(client, "browseFilesystem")
      .mockResolvedValueOnce({ current_path: "/one", parent_path: "/" })
      .mockReturnValueOnce(slow.promise)
      .mockResolvedValueOnce({ current_path: "/two" })
      .mockRejectedValueOnce(new Error("Permission denied"));
    render(browser(client));
    await screen.findByDisplayValue("/one");
    fireEvent.click(screen.getByRole("button", { name: /Up/ }));
    fireEvent.change(pathInput(), { target: { value: "/two" } });
    await act(async () => {
      fireEvent.click(browseButton());
    });
    expect(browse.mock.calls[2]?.[0]).toBe("/two");
    await act(async () => slow.reject(new Error("Stale failure")));
    expect(pathInput().value).toBe("/two");
    expect(screen.queryByRole("alert")).toBeNull();
    await act(async () => {
      fireEvent.click(browseButton());
    });
    expect(screen.getByRole("alert").textContent).toBe("Permission denied");
  });

  it("discards the previous session's entries and pending navigation on close", async () => {
    const client = new AnvilApiClient();
    const slow = pendingRequest<FilesystemBrowseResponseV2>();
    const reopened = pendingRequest<FilesystemBrowseResponseV2>();
    const browse = vi.spyOn(client, "browseFilesystem")
      .mockResolvedValueOnce({
        current_path: "/one",
        entries: [{ name: "old", path: "/one/old", has_anvil_state: true }],
      })
      .mockReturnValueOnce(slow.promise)
      .mockReturnValueOnce(reopened.promise);
    const { rerender } = render(browser(client));
    fireEvent.click(await screen.findByText("old/"));
    rerender(browser(client, false));
    rerender(browser(client));
    await act(async () => slow.resolve({ current_path: "/one/old" }));
    expect(browse.mock.calls[1]?.[1]?.signal?.aborted).toBe(true);
    expect(screen.queryByText("old/")).toBeNull();
    expect(pathInput().value).toBe("");
    await act(async () => reopened.resolve({ current_path: "/new" }));
    expect(pathInput().value).toBe("/new");
  });

  it("ignores an old host's open result after the browser switches clients", async () => {
    const previous = new AnvilApiClient();
    const current = new AnvilApiClient();
    vi.spyOn(previous, "browseFilesystem").mockResolvedValue({ current_path: "/one" });
    vi.spyOn(current, "browseFilesystem").mockResolvedValue({ current_path: "/two" });
    const pending = pendingRequest<RepositoryOpenResponseV2>();
    vi.spyOn(previous, "openRepository").mockReturnValueOnce(pending.promise);
    const onOpened = vi.fn();
    const modal = (client: AnvilApiClient) => (
      <OpenRepositoryModal open client={client} onClose={vi.fn()} onOpened={onOpened} />
    );
    const { rerender } = render(modal(previous));
    await screen.findByDisplayValue("/one");
    fireEvent.click(screen.getByRole("button", { name: "Open Path" }));
    rerender(modal(current));
    await screen.findByDisplayValue("/two");
    await act(async () => pending.resolve({
      action: "opened",
      repository: {
        id: "0123456789abcdef01234567",
        label: "Old host",
        project_id: "old",
        expected_schema_version: 2,
        native_writer: true,
        writable: true,
      },
    }));
    expect(onOpened).not.toHaveBeenCalled();
    expect(pathInput().disabled).toBe(false);
    expect(pathInput().value).toBe("/two");
  });
});
