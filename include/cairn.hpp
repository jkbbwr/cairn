#ifndef CAIRN_HPP
#define CAIRN_HPP

/*
 * Cairn OS C++20 Header-Only RAII SDK (v1.0)
 *
 * Zero-STL, zero-exceptions, zero-RTTI, freestanding-compatible C++20 layer
 * over `include/cairn_app.h` and `include/cairn.h`.
 *
 * Compatible with:
 *   -std=c++20 -fno-exceptions -fno-rtti -ffreestanding
 */

#include "cairn_app.h"

namespace cairn {

namespace detail {

template <typename T>
struct RemoveRef {
    using Type = T;
};

template <typename T>
struct RemoveRef<T &> {
    using Type = T;
};

template <typename T>
struct RemoveRef<T &&> {
    using Type = T;
};

template <typename T>
[[nodiscard]] constexpr typename RemoveRef<T>::Type &&move(T &&value) noexcept {
    return static_cast<typename RemoveRef<T>::Type &&>(value);
}

template <typename A, typename B>
inline constexpr bool IsSame = false;

template <typename T>
inline constexpr bool IsSame<T, T> = true;

template <typename T>
inline constexpr bool IsConst = false;

template <typename T>
inline constexpr bool IsConst<const T> = true;

template <typename T>
concept CopyConstructible = requires(const T &x) { T(x); };

template <typename T>
concept MoveConstructible = requires(T &&x) { T(move(x)); };

[[nodiscard]] constexpr size_t cstr_len(const char *s) noexcept {
    if (s == nullptr) {
        return 0U;
    }
    size_t n = 0U;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

template <typename T>
struct Box {
    T item;

    static void *operator new(size_t, void *ptr) noexcept {
        return ptr;
    }
};

} // namespace detail

/* -------------------------------------------------------------------------
 * Move-only RAII Capability Handle (`cairn::Cap<Kind>`)
 * ------------------------------------------------------------------------- */

enum class CapKind : uint32_t {
    Any = 0U,
    Domain,
    CSpace,
    Quota,
    SystemRing,
    Ring,
    Slab,
    Doorbell,
    Endpoint,
    Memory,
    Irq,
    Iommu,
};

template <CapKind Kind = CapKind::Any>
class Cap {
public:
    static constexpr CapKind kind = Kind;

    constexpr Cap() noexcept : slot_(CAIRN_CAP_INVALID) {}

    explicit constexpr Cap(uint32_t slot) noexcept : slot_(slot) {}

    Cap(const Cap &) = delete;
    Cap &operator=(const Cap &) = delete;

    constexpr Cap(Cap &&other) noexcept : slot_(other.slot_) {
        other.slot_ = CAIRN_CAP_INVALID;
    }

    Cap &operator=(Cap &&other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    ~Cap() noexcept {
        reset();
    }

    [[nodiscard]] static constexpr Cap invalid() noexcept {
        return Cap{};
    }

    [[nodiscard]] constexpr bool valid() const noexcept {
        return slot_ != CAIRN_CAP_INVALID;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return valid();
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept {
        return slot_;
    }

    [[nodiscard]] constexpr uint32_t release() noexcept {
        uint32_t s = slot_;
        slot_ = CAIRN_CAP_INVALID;
        return s;
    }

    void reset(uint32_t new_slot = CAIRN_CAP_INVALID) noexcept {
        if (slot_ != CAIRN_CAP_INVALID) {
            (void)cairn_cap_close(slot_);
        }
        slot_ = new_slot;
    }

private:
    uint32_t slot_;
};

using AnyCap = Cap<CapKind::Any>;
using DomainCap = Cap<CapKind::Domain>;
using CSpaceCap = Cap<CapKind::CSpace>;
using QuotaCap = Cap<CapKind::Quota>;
using RingCap = Cap<CapKind::Ring>;
using SlabCap = Cap<CapKind::Slab>;
using DoorbellCap = Cap<CapKind::Doorbell>;
using EndpointCap = Cap<CapKind::Endpoint>;
using MemoryCap = Cap<CapKind::Memory>;

/* -------------------------------------------------------------------------
 * Zero-Exception Result Type (`cairn::Result<T>` & `cairn::Result<void>`)
 * ------------------------------------------------------------------------- */

template <typename T>
class Result {
public:
    [[nodiscard]] static Result ok(T value) noexcept {
        return Result(OkTag{}, detail::move(value));
    }

    [[nodiscard]] static constexpr Result err(int64_t code) noexcept {
        return Result(ErrTag{}, code);
    }

    Result(const Result &other) noexcept
        requires detail::CopyConstructible<T>
        : ok_(other.ok_) {
        if (ok_) {
            new (&storage_.box) detail::Box<T>{other.storage_.box.item};
        } else {
            storage_.err = other.storage_.err;
        }
    }

    Result(Result &&other) noexcept
        requires detail::MoveConstructible<T>
        : ok_(other.ok_) {
        if (ok_) {
            new (&storage_.box) detail::Box<T>{detail::move(other.storage_.box.item)};
        } else {
            storage_.err = other.storage_.err;
        }
    }

    Result &operator=(const Result &other) noexcept
        requires detail::CopyConstructible<T>
    {
        if (this != &other) {
            destroy();
            ok_ = other.ok_;
            if (ok_) {
                new (&storage_.box) detail::Box<T>{other.storage_.box.item};
            } else {
                storage_.err = other.storage_.err;
            }
        }
        return *this;
    }

    Result &operator=(Result &&other) noexcept
        requires detail::MoveConstructible<T>
    {
        if (this != &other) {
            destroy();
            ok_ = other.ok_;
            if (ok_) {
                new (&storage_.box) detail::Box<T>{detail::move(other.storage_.box.item)};
            } else {
                storage_.err = other.storage_.err;
            }
        }
        return *this;
    }

    ~Result() noexcept {
        destroy();
    }

    [[nodiscard]] constexpr bool is_ok() const noexcept {
        return ok_;
    }

    [[nodiscard]] constexpr bool is_err() const noexcept {
        return !ok_;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return ok_;
    }

    [[nodiscard]] constexpr int64_t error() const noexcept {
        return ok_ ? static_cast<int64_t>(CAIRN_OK) : storage_.err;
    }

    [[nodiscard]] T &value() & noexcept {
        return storage_.box.item;
    }

    [[nodiscard]] const T &value() const & noexcept {
        return storage_.box.item;
    }

    [[nodiscard]] T &&value() && noexcept {
        return detail::move(storage_.box.item);
    }

    [[nodiscard]] T value_or(T fallback) && noexcept {
        if (ok_) {
            return detail::move(storage_.box.item);
        }
        return fallback;
    }

private:
    struct OkTag {};
    struct ErrTag {};

    union Storage {
        detail::Box<T> box;
        int64_t err;

        constexpr Storage() noexcept : err(0) {}
        explicit Storage(T &&v) noexcept : box{detail::move(v)} {}
        constexpr Storage(ErrTag, int64_t e) noexcept : err(e) {}
        ~Storage() noexcept {}
    };

    Result(OkTag, T &&v) noexcept : storage_(detail::move(v)), ok_(true) {}
    constexpr Result(ErrTag, int64_t code) noexcept : storage_(ErrTag{}, code), ok_(false) {}

    void destroy() noexcept {
        if (ok_) {
            storage_.box.~Box();
            ok_ = false;
        }
    }

    Storage storage_;
    bool ok_;
};

template <>
class Result<void> {
public:
    [[nodiscard]] static constexpr Result ok() noexcept {
        return Result(CAIRN_OK);
    }

    [[nodiscard]] static constexpr Result err(int64_t code) noexcept {
        return Result(code < 0 ? code : CAIRN_ERR_INVAL);
    }

    [[nodiscard]] constexpr bool is_ok() const noexcept {
        return err_ == CAIRN_OK;
    }

    [[nodiscard]] constexpr bool is_err() const noexcept {
        return err_ != CAIRN_OK;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return is_ok();
    }

    [[nodiscard]] constexpr int64_t error() const noexcept {
        return err_;
    }

private:
    explicit constexpr Result(int64_t code) noexcept : err_(code) {}

    int64_t err_;
};

/* -------------------------------------------------------------------------
 * Non-Owning Views (`cairn::Span<T>` & `cairn::StrView`)
 * ------------------------------------------------------------------------- */

template <typename T>
class Span {
public:
    constexpr Span() noexcept : data_(nullptr), size_(0U) {}

    constexpr Span(T *ptr, size_t len) noexcept : data_(ptr), size_(len) {}

    template <size_t N>
    constexpr Span(T (&arr)[N]) noexcept : data_(arr), size_(N) {}

    template <typename U>
        requires(!detail::IsConst<U> && detail::IsSame<const U, T>)
    constexpr Span(Span<U> other) noexcept : data_(other.data()), size_(other.size()) {}

    [[nodiscard]] constexpr T *data() const noexcept {
        return data_;
    }

    [[nodiscard]] constexpr size_t size() const noexcept {
        return size_;
    }

    [[nodiscard]] constexpr bool empty() const noexcept {
        return size_ == 0U;
    }

    [[nodiscard]] constexpr T &operator[](size_t idx) const noexcept {
        return data_[idx];
    }

    [[nodiscard]] constexpr T *begin() const noexcept {
        return data_;
    }

    [[nodiscard]] constexpr T *end() const noexcept {
        return data_ + size_;
    }

    [[nodiscard]] constexpr Span first(size_t count) const noexcept {
        size_t n = count < size_ ? count : size_;
        return Span(data_, n);
    }

    [[nodiscard]] constexpr Span last(size_t count) const noexcept {
        size_t n = count < size_ ? count : size_;
        return Span(data_ + (size_ - n), n);
    }

    [[nodiscard]] constexpr Span subspan(size_t offset, size_t count) const noexcept {
        if (offset >= size_) {
            return Span{};
        }
        size_t rem = size_ - offset;
        size_t n = count < rem ? count : rem;
        return Span(data_ + offset, n);
    }

private:
    T *data_;
    size_t size_;
};

using ByteSpan = Span<uint8_t>;
using ConstByteSpan = Span<const uint8_t>;

class StrView {
public:
    constexpr StrView() noexcept : data_(nullptr), size_(0U) {}

    constexpr StrView(const char *ptr, size_t len) noexcept : data_(ptr), size_(len) {}

    constexpr StrView(const char *cstr) noexcept
        : data_(cstr), size_(detail::cstr_len(cstr)) {}

    [[nodiscard]] constexpr const char *data() const noexcept {
        return data_;
    }

    [[nodiscard]] constexpr size_t size() const noexcept {
        return size_;
    }

    [[nodiscard]] constexpr bool empty() const noexcept {
        return size_ == 0U;
    }

    [[nodiscard]] constexpr char operator[](size_t idx) const noexcept {
        return data_[idx];
    }

    [[nodiscard]] constexpr const char *begin() const noexcept {
        return data_;
    }

    [[nodiscard]] constexpr const char *end() const noexcept {
        return data_ + size_;
    }

    [[nodiscard]] constexpr StrView substr(size_t pos, size_t count) const noexcept {
        if (pos >= size_) {
            return StrView{};
        }
        size_t rem = size_ - pos;
        size_t n = count < rem ? count : rem;
        return StrView(data_ + pos, n);
    }

    [[nodiscard]] constexpr bool starts_with(StrView prefix) const noexcept {
        if (prefix.size_ > size_) {
            return false;
        }
        for (size_t i = 0U; i < prefix.size_; ++i) {
            if (data_[i] != prefix.data_[i]) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] Span<const uint8_t> as_bytes() const noexcept {
        return Span<const uint8_t>(reinterpret_cast<const uint8_t *>(data_), size_);
    }

    [[nodiscard]] constexpr bool operator==(StrView rhs) const noexcept {
        if (size_ != rhs.size_) {
            return false;
        }
        for (size_t i = 0U; i < size_; ++i) {
            if (data_[i] != rhs.data_[i]) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool operator!=(StrView rhs) const noexcept {
        return !(*this == rhs);
    }

private:
    const char *data_;
    size_t size_;
};

/* -------------------------------------------------------------------------
 * I/O (`cairn::io`)
 * ------------------------------------------------------------------------- */

namespace io {

[[nodiscard]] inline Result<size_t> write(Span<const uint8_t> data) noexcept {
    int64_t rc = cairn_write(data.data(), data.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<size_t> write(StrView text) noexcept {
    return write(text.as_bytes());
}

[[nodiscard]] inline Result<size_t> puts(const char *s) noexcept {
    int64_t rc = cairn_puts(s);
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<size_t> puts(StrView text) noexcept {
    return write(text.as_bytes());
}

[[nodiscard]] inline Result<size_t> read(Span<uint8_t> buf) noexcept {
    int64_t rc = cairn_read(buf.data(), buf.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<void> flush() noexcept {
    int64_t rc = cairn_flush();
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

} // namespace io

/* -------------------------------------------------------------------------
 * Object Store (`cairn::store`)
 * ------------------------------------------------------------------------- */

namespace store {

[[nodiscard]] inline Result<size_t> get(const char *name, Span<uint8_t> buf) noexcept {
    int64_t rc = cairn_store_get(name, buf.data(), buf.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<void> put(const char *name, Span<const uint8_t> data) noexcept {
    int64_t rc = cairn_store_put(name, data.data(), data.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> put(const char *name, StrView data) noexcept {
    return put(name, data.as_bytes());
}

/*
 * Queries `cairn-store` objects matching `filter` (`"key=value"`, or empty for all).
 * Populates `out` with newline-delimited UTF-8 records `"name\tsize\tsealed\ttags\n"`.
 */
[[nodiscard]] inline Result<size_t> query(StrView filter, Span<uint8_t> out) noexcept {
    int64_t rc = cairn_store_query(filter.data(), filter.size(), out.data(), out.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<size_t> query(Span<uint8_t> out) noexcept {
    return query(StrView{}, out);
}

[[nodiscard]] inline Result<void> tag(StrView name, StrView key, StrView val) noexcept {
    const char *vptr = val.data() != nullptr ? val.data() : "";
    int64_t rc = cairn_store_tag(name.data(), name.size(), key.data(), key.size(), vptr, val.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> untag(StrView name, StrView key) noexcept {
    int64_t rc = cairn_store_tag(name.data(), name.size(), key.data(), key.size(), nullptr, 0U);
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> seal(StrView name) noexcept {
    int64_t rc = cairn_store_seal(name.data(), name.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> del(StrView name) noexcept {
    int64_t rc = cairn_store_delete(name.data(), name.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<uint64_t> snap_create(StrView label) noexcept {
    int64_t rc = cairn_store_snap_create(label.data(), label.size());
    if (rc < 0) {
        return Result<uint64_t>::err(rc);
    }
    return Result<uint64_t>::ok(static_cast<uint64_t>(rc));
}

[[nodiscard]] inline Result<void> rollback(StrView label) noexcept {
    int64_t rc = cairn_store_rollback(label.data(), label.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

} // namespace store

/* -------------------------------------------------------------------------
 * Filesystem (`cairn::fs`)
 * ------------------------------------------------------------------------- */

namespace fs {

struct Stat {
    bool is_dir;
    uint64_t size;
};

[[nodiscard]] inline Result<size_t> read(const char *path, Span<uint8_t> buf) noexcept {
    int64_t rc = cairn_fs_read(path, buf.data(), buf.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<void> write(const char *path, Span<const uint8_t> data) noexcept {
    int64_t rc = cairn_fs_write(path, data.data(), data.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> write(const char *path, StrView data) noexcept {
    return write(path, data.as_bytes());
}

[[nodiscard]] inline Result<void> mkdir(StrView path) noexcept {
    int64_t rc = cairn_fs_mkdir(path.data(), path.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> remove(StrView path) noexcept {
    int64_t rc = cairn_fs_remove(path.data(), path.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<Stat> stat(StrView path) noexcept {
    uint8_t is_dir = 0U;
    uint64_t size = 0U;
    int64_t rc = cairn_fs_stat(path.data(), path.size(), &is_dir, &size);
    if (rc < 0) {
        return Result<Stat>::err(rc);
    }
    return Result<Stat>::ok(Stat{is_dir != 0U, size});
}

[[nodiscard]] inline bool exists(StrView path) noexcept {
    return cairn_fs_stat(path.data(), path.size(), nullptr, nullptr) == CAIRN_OK;
}

/*
 * Lists directory entries at `path` into `out` as newline-delimited UTF-8 records
 * `"name\tdir|file\tsize\n"`. Pass an empty default `Span<uint8_t>{}` to query
 * total formatted byte length without copying.
 */
[[nodiscard]] inline Result<size_t> list_dir(StrView path, Span<uint8_t> out) noexcept {
    int64_t rc = cairn_fs_list_dir(path.data(), path.size(), out.data(), out.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

} // namespace fs

/* -------------------------------------------------------------------------
 * Capability-Scoped Networking (`cairn::net`)
 * ------------------------------------------------------------------------- */

namespace net {

struct Ipv4Addr {
    uint8_t octets[4];

    [[nodiscard]] static constexpr Ipv4Addr make(uint8_t a, uint8_t b, uint8_t c, uint8_t d) noexcept {
        return Ipv4Addr{{a, b, c, d}};
    }

    [[nodiscard]] static constexpr Ipv4Addr localhost() noexcept {
        return Ipv4Addr{{127U, 0U, 0U, 1U}};
    }

    [[nodiscard]] static constexpr Ipv4Addr unspecified() noexcept {
        return Ipv4Addr{{0U, 0U, 0U, 0U}};
    }

    [[nodiscard]] constexpr bool operator==(const Ipv4Addr &rhs) const noexcept {
        return octets[0] == rhs.octets[0] && octets[1] == rhs.octets[1] &&
               octets[2] == rhs.octets[2] && octets[3] == rhs.octets[3];
    }

    [[nodiscard]] constexpr bool operator!=(const Ipv4Addr &rhs) const noexcept {
        return !(*this == rhs);
    }
};

[[nodiscard]] inline Result<Ipv4Addr> resolve(StrView host) noexcept {
    Ipv4Addr addr{{0U, 0U, 0U, 0U}};
    int64_t rc = cairn_net_resolve(host.data(), host.size(), addr.octets);
    if (rc < 0) {
        return Result<Ipv4Addr>::err(rc);
    }
    return Result<Ipv4Addr>::ok(addr);
}

class TcpListener;

class TcpStream {
public:
    static constexpr uint32_t INVALID_CONN = 0xFFFFFFFFU;

    constexpr TcpStream() noexcept : conn_id_(INVALID_CONN) {}

    TcpStream(const TcpStream &) = delete;
    TcpStream &operator=(const TcpStream &) = delete;

    constexpr TcpStream(TcpStream &&other) noexcept : conn_id_(other.conn_id_) {
        other.conn_id_ = INVALID_CONN;
    }

    TcpStream &operator=(TcpStream &&other) noexcept {
        if (this != &other) {
            (void)close();
            conn_id_ = other.conn_id_;
            other.conn_id_ = INVALID_CONN;
        }
        return *this;
    }

    ~TcpStream() noexcept {
        (void)close();
    }

    [[nodiscard]] static Result<TcpStream> connect(Ipv4Addr addr, uint16_t port) noexcept {
        int64_t rc = cairn_tcp_connect(addr.octets, port);
        if (rc < 0) {
            return Result<TcpStream>::err(rc);
        }
        return Result<TcpStream>::ok(TcpStream(static_cast<uint32_t>(rc)));
    }

    [[nodiscard]] constexpr bool valid() const noexcept {
        return conn_id_ != INVALID_CONN;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return valid();
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept {
        return conn_id_;
    }

    [[nodiscard]] Result<size_t> read(Span<uint8_t> buf) noexcept {
        if (!valid()) {
            return Result<size_t>::ok(0U);
        }
        int64_t rc = cairn_tcp_read(conn_id_, buf.data(), buf.size());
        if (rc < 0) {
            return Result<size_t>::err(rc);
        }
        return Result<size_t>::ok(static_cast<size_t>(rc));
    }

    [[nodiscard]] Result<size_t> write(Span<const uint8_t> data) noexcept {
        if (!valid()) {
            return Result<size_t>::err(CAIRN_ERR_INVAL);
        }
        int64_t rc = cairn_tcp_write(conn_id_, data.data(), data.size());
        if (rc < 0) {
            return Result<size_t>::err(rc);
        }
        return Result<size_t>::ok(static_cast<size_t>(rc));
    }

    [[nodiscard]] Result<size_t> write(StrView text) noexcept {
        return write(text.as_bytes());
    }

    [[nodiscard]] Result<void> write_all(Span<const uint8_t> data) noexcept {
        size_t offset = 0U;
        while (offset < data.size()) {
            auto res = write(data.subspan(offset, data.size() - offset));
            if (res.is_err()) {
                return Result<void>::err(res.error());
            }
            if (res.value() == 0U) {
                return Result<void>::err(CAIRN_ERR_AGAIN);
            }
            offset += res.value();
        }
        return Result<void>::ok();
    }

    [[nodiscard]] Result<void> write_all(StrView text) noexcept {
        return write_all(text.as_bytes());
    }

    [[nodiscard]] Result<void> close() noexcept {
        if (conn_id_ == INVALID_CONN) {
            return Result<void>::ok();
        }
        uint32_t id = conn_id_;
        conn_id_ = INVALID_CONN;
        int64_t rc = cairn_tcp_close(id);
        if (rc < 0) {
            return Result<void>::err(rc);
        }
        return Result<void>::ok();
    }

private:
    friend class TcpListener;

    explicit constexpr TcpStream(uint32_t conn_id) noexcept : conn_id_(conn_id) {}

    uint32_t conn_id_;
};

struct AcceptedTcp {
    TcpStream stream;
    Ipv4Addr peer_ip;
    uint16_t peer_port;
};

class TcpListener {
public:
    [[nodiscard]] static Result<TcpListener> bind(uint16_t port) noexcept {
        int64_t rc = cairn_tcp_listen(port);
        if (rc < 0) {
            return Result<TcpListener>::err(rc);
        }
        return Result<TcpListener>::ok(TcpListener(port));
    }

    [[nodiscard]] constexpr uint16_t port() const noexcept {
        return port_;
    }

    [[nodiscard]] Result<AcceptedTcp> accept(uint32_t max_polls = 4000U) const noexcept {
        Ipv4Addr peer_ip{{0U, 0U, 0U, 0U}};
        uint16_t peer_port = 0U;
        int64_t rc = cairn_tcp_accept(port_, max_polls, peer_ip.octets, &peer_port);
        if (rc < 0) {
            return Result<AcceptedTcp>::err(rc);
        }
        return Result<AcceptedTcp>::ok(AcceptedTcp{
            TcpStream(static_cast<uint32_t>(rc)),
            peer_ip,
            peer_port,
        });
    }

private:
    explicit constexpr TcpListener(uint16_t port) noexcept : port_(port) {}

    uint16_t port_;
};

struct UdpDatagram {
    size_t len;
    Ipv4Addr src_ip;
    uint16_t src_port;
};

class UdpSocket {
public:
    [[nodiscard]] static constexpr UdpSocket bind(uint16_t local_port) noexcept {
        return UdpSocket(local_port);
    }

    [[nodiscard]] constexpr uint16_t local_port() const noexcept {
        return local_port_;
    }

    [[nodiscard]] Result<size_t> send_to(
        Span<const uint8_t> data,
        Ipv4Addr dst,
        uint16_t dst_port) const noexcept {
        int64_t rc = cairn_udp_send(dst.octets, dst_port, local_port_, data.data(), data.size());
        if (rc < 0) {
            return Result<size_t>::err(rc);
        }
        return Result<size_t>::ok(static_cast<size_t>(rc));
    }

    [[nodiscard]] Result<size_t> send_to(
        StrView text,
        Ipv4Addr dst,
        uint16_t dst_port) const noexcept {
        return send_to(text.as_bytes(), dst, dst_port);
    }

    [[nodiscard]] Result<UdpDatagram> recv_from(Span<uint8_t> buf) const noexcept {
        Ipv4Addr src_ip{{0U, 0U, 0U, 0U}};
        uint16_t src_port = 0U;
        int64_t rc = cairn_udp_recv(local_port_, buf.data(), buf.size(), src_ip.octets, &src_port);
        if (rc < 0) {
            return Result<UdpDatagram>::err(rc);
        }
        return Result<UdpDatagram>::ok(UdpDatagram{
            static_cast<size_t>(rc),
            src_ip,
            src_port,
        });
    }

private:
    explicit constexpr UdpSocket(uint16_t local_port) noexcept : local_port_(local_port) {}

    uint16_t local_port_;
};

} // namespace net

/* -------------------------------------------------------------------------
 * Monotonic Clock, Hardware RTC Wall Clock & Sleep (`cairn::time`)
 * ------------------------------------------------------------------------- */

namespace time {

[[nodiscard]] inline uint64_t now_ns() noexcept {
    return cairn_clock_ns();
}

[[nodiscard]] inline uint64_t wall_clock_unix_secs() noexcept {
    return cairn_wall_clock_unix_secs();
}

inline void sleep_ns(uint64_t ns) noexcept {
    cairn_sleep_ns(ns);
}

inline void sleep_ms(uint64_t ms) noexcept {
    cairn_sleep_ms(ms);
}

} // namespace time

/* -------------------------------------------------------------------------
 * Launch Environment, Scoped Env & Capability Grants (`cairn::env`)
 * ------------------------------------------------------------------------- */

namespace env {

[[nodiscard]] inline size_t argc() noexcept {
    return cairn_app_argc();
}

[[nodiscard]] inline Result<size_t> arg(size_t idx, Span<char> buf) noexcept {
    int64_t rc = cairn_app_arg(idx, buf.data(), buf.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<size_t> get(StrView key, Span<char> out) noexcept {
    int64_t rc = cairn_env_get(key.data(), key.size(), out.data(), out.size());
    if (rc < 0) {
        return Result<size_t>::err(rc);
    }
    return Result<size_t>::ok(static_cast<size_t>(rc));
}

[[nodiscard]] inline Result<void> set(StrView key, StrView val) noexcept {
    const char *vptr = val.data() != nullptr ? val.data() : "";
    int64_t rc = cairn_env_set(key.data(), key.size(), vptr, val.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline Result<void> remove(StrView key) noexcept {
    int64_t rc = cairn_env_remove(key.data(), key.size());
    if (rc < 0) {
        return Result<void>::err(rc);
    }
    return Result<void>::ok();
}

[[nodiscard]] inline bool is_interactive() noexcept {
    return cairn_app_is_interactive() != 0;
}

[[nodiscard]] inline size_t grant_count() noexcept {
    return cairn_cap_grant_count();
}

template <CapKind Kind = CapKind::Any>
[[nodiscard]] inline Result<Cap<Kind>> claim_grant(
    size_t grant_idx,
    uint32_t dst_slot) noexcept {
    int64_t rc = cairn_cap_claim(grant_idx, dst_slot);
    if (rc < 0) {
        return Result<Cap<Kind>>::err(rc);
    }
    return Result<Cap<Kind>>::ok(Cap<Kind>(static_cast<uint32_t>(rc)));
}

} // namespace env

/* -------------------------------------------------------------------------
 * Cairn-Style Concurrent Child Spawn & Zero-Copy SPSC IPC (`cairn::ipc`)
 * ------------------------------------------------------------------------- */

namespace ipc {

struct ChildExit {
    int32_t code;
    bool faulted;

    [[nodiscard]] constexpr bool is_clean() const noexcept {
        return !faulted && code == 0;
    }
};

struct ReceivedMsg {
    uint16_t op;
    uint64_t tag;
    size_t len;
};

struct Reply {
    uint64_t tag;
    int64_t result;
    size_t len;

    [[nodiscard]] constexpr bool is_ok() const noexcept {
        return result >= 0;
    }
};

class ChildChannel {
public:
    constexpr ChildChannel() noexcept : ch_{} {}

    ChildChannel(const ChildChannel &) = delete;
    ChildChannel &operator=(const ChildChannel &) = delete;

    constexpr ChildChannel(ChildChannel &&other) noexcept : ch_(other.ch_) {
        other.ch_.active = 0U;
        other.ch_.child_handle = 0U;
    }

    ChildChannel &operator=(ChildChannel &&other) noexcept {
        if (this != &other) {
            if (valid()) {
                (void)cairn_ipc_wait(&ch_, CAIRN_IPC_WAIT_KILL, nullptr);
            }
            ch_ = other.ch_;
            other.ch_.active = 0U;
            other.ch_.child_handle = 0U;
        }
        return *this;
    }

    ~ChildChannel() noexcept {
        if (valid()) {
            (void)cairn_ipc_wait(&ch_, CAIRN_IPC_WAIT_KILL, nullptr);
        }
    }

    [[nodiscard]] static Result<ChildChannel> spawn(
        const char *prog,
        const char *args_nul_sep = nullptr,
        size_t args_len = 0U) noexcept {
        cairn_ipc_channel_t ch{};
        int64_t rc = cairn_ipc_spawn(prog, args_nul_sep, args_len, &ch);
        if (rc < 0) {
            return Result<ChildChannel>::err(rc);
        }
        return Result<ChildChannel>::ok(ChildChannel(ch));
    }

    [[nodiscard]] static Result<ChildChannel> spawn(
        const char *prog,
        Span<const StrView> args) noexcept {
        if (args.empty()) {
            return spawn(prog, nullptr, 0U);
        }
        char packed[512] = {};
        size_t pos = 0U;
        for (size_t i = 0U; i < args.size(); ++i) {
            const StrView arg = args[i];
            if (arg.size() > 0U && arg.data() == nullptr) {
                return Result<ChildChannel>::err(CAIRN_ERR_INVAL);
            }
            if (pos + arg.size() + 1U > sizeof(packed)) {
                return Result<ChildChannel>::err(CAIRN_ERR_OVERFLOW);
            }
            for (size_t j = 0U; j < arg.size(); ++j) {
                packed[pos++] = arg[j];
            }
            packed[pos++] = '\0';
        }
        return spawn(prog, packed, pos);
    }

    [[nodiscard]] constexpr bool valid() const noexcept {
        return ch_.active != 0U;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return valid();
    }

    [[nodiscard]] constexpr uint32_t peer_domain_id() const noexcept {
        return ch_.peer_domain_id;
    }

    [[nodiscard]] constexpr uint32_t child_handle() const noexcept {
        return ch_.child_handle;
    }

    [[nodiscard]] constexpr uint32_t ring_len() const noexcept {
        return ch_.ring_len;
    }

    [[nodiscard]] constexpr uint32_t slot_size() const noexcept {
        return ch_.slot_size;
    }

    [[nodiscard]] constexpr const cairn_ipc_channel_t &raw() const noexcept {
        return ch_;
    }

    [[nodiscard]] Result<size_t> call(
        uint16_t op,
        Span<const uint8_t> req,
        Span<uint8_t> resp) noexcept {
        int64_t rc = cairn_ipc_call(&ch_, op, req.data(), req.size(), resp.data(), resp.size());
        if (rc < 0) {
            return Result<size_t>::err(rc);
        }
        size_t len = static_cast<size_t>(rc);
        return Result<size_t>::ok(len < resp.size() ? len : resp.size());
    }

    [[nodiscard]] Result<size_t> call(
        uint16_t op,
        StrView req,
        Span<uint8_t> resp) noexcept {
        return call(op, req.as_bytes(), resp);
    }

    [[nodiscard]] Result<uint64_t> send(uint16_t op, Span<const uint8_t> req) noexcept {
        int64_t rc = cairn_ipc_send(&ch_, op, req.data(), req.size());
        if (rc < 0) {
            return Result<uint64_t>::err(rc);
        }
        return Result<uint64_t>::ok(static_cast<uint64_t>(rc));
    }

    [[nodiscard]] Result<uint64_t> send(uint16_t op, StrView req) noexcept {
        return send(op, req.as_bytes());
    }

    [[nodiscard]] Result<Reply> poll_reply(
        Span<uint8_t> resp,
        uint32_t timeout_ms = 0U) noexcept {
        uint64_t tag = 0U;
        int64_t rc = cairn_ipc_poll_reply(&ch_, &tag, resp.data(), resp.size(), timeout_ms);
        if (tag == 0U && rc < 0) {
            return Result<Reply>::err(rc);
        }
        size_t copied = 0U;
        if (rc > 0) {
            size_t n = static_cast<size_t>(rc);
            copied = n < resp.size() ? n : resp.size();
        }
        return Result<Reply>::ok(Reply{tag, rc, copied});
    }

    [[nodiscard]] Result<ChildExit> wait(uint32_t flags = 0U) noexcept {
        int32_t code = 0;
        int64_t rc = cairn_ipc_wait(&ch_, flags, &code);
        if (rc < 0) {
            return Result<ChildExit>::err(rc);
        }
        return Result<ChildExit>::ok(ChildExit{code, rc != 0});
    }

    [[nodiscard]] Result<ChildExit> try_wait() noexcept {
        return wait(CAIRN_IPC_WAIT_NONBLOCK);
    }

    [[nodiscard]] Result<ChildExit> kill() noexcept {
        return wait(CAIRN_IPC_WAIT_KILL);
    }

private:
    explicit constexpr ChildChannel(const cairn_ipc_channel_t &ch) noexcept : ch_(ch) {}

    cairn_ipc_channel_t ch_;
};

class ParentChannel {
public:
    constexpr ParentChannel() noexcept : ch_{} {}

    ParentChannel(const ParentChannel &) = delete;
    ParentChannel &operator=(const ParentChannel &) = delete;

    constexpr ParentChannel(ParentChannel &&other) noexcept : ch_(other.ch_) {
        other.ch_.active = 0U;
    }

    ParentChannel &operator=(ParentChannel &&other) noexcept {
        if (this != &other) {
            ch_ = other.ch_;
            other.ch_.active = 0U;
        }
        return *this;
    }

    ~ParentChannel() noexcept {
        ch_.active = 0U;
    }

    [[nodiscard]] static Result<ParentChannel> attach() noexcept {
        cairn_ipc_channel_t ch{};
        int64_t rc = cairn_ipc_attach_parent(&ch);
        if (rc < 0) {
            return Result<ParentChannel>::err(rc);
        }
        return Result<ParentChannel>::ok(ParentChannel(ch));
    }

    [[nodiscard]] constexpr bool valid() const noexcept {
        return ch_.active != 0U;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return valid();
    }

    [[nodiscard]] constexpr uint32_t peer_domain_id() const noexcept {
        return ch_.peer_domain_id;
    }

    [[nodiscard]] constexpr uint32_t ring_len() const noexcept {
        return ch_.ring_len;
    }

    [[nodiscard]] constexpr uint32_t slot_size() const noexcept {
        return ch_.slot_size;
    }

    [[nodiscard]] constexpr const cairn_ipc_channel_t &raw() const noexcept {
        return ch_;
    }

    [[nodiscard]] Result<ReceivedMsg> recv(Span<uint8_t> buf, uint32_t timeout_ms) noexcept {
        uint16_t op = 0U;
        uint64_t tag = 0U;
        int64_t rc = cairn_ipc_recv(&ch_, &op, &tag, buf.data(), buf.size(), timeout_ms);
        if (rc < 0) {
            return Result<ReceivedMsg>::err(rc);
        }
        return Result<ReceivedMsg>::ok(ReceivedMsg{op, tag, static_cast<size_t>(rc)});
    }

    [[nodiscard]] Result<ReceivedMsg> try_recv(Span<uint8_t> buf) noexcept {
        return recv(buf, 0U);
    }

    [[nodiscard]] Result<void> reply(
        uint64_t tag,
        int64_t status,
        Span<const uint8_t> resp = {}) noexcept {
        int64_t rc = cairn_ipc_reply(&ch_, tag, status, resp.data(), resp.size());
        if (rc < 0) {
            return Result<void>::err(rc);
        }
        return Result<void>::ok();
    }

    [[nodiscard]] Result<void> reply(
        uint64_t tag,
        int64_t status,
        StrView resp) noexcept {
        return reply(tag, status, resp.as_bytes());
    }

private:
    explicit constexpr ParentChannel(const cairn_ipc_channel_t &ch) noexcept : ch_(ch) {}

    cairn_ipc_channel_t ch_;
};

} // namespace ipc

/* -------------------------------------------------------------------------
 * Process & Domain Helpers
 * ------------------------------------------------------------------------- */

[[nodiscard]] inline uint32_t domain_id() noexcept {
    return cairn_domain_id();
}

inline void yield() noexcept {
    (void)cairn_yield();
}

[[noreturn]] inline void exit(int code) noexcept {
    cairn_app_exit(code);
}

} // namespace cairn

#endif // CAIRN_HPP
