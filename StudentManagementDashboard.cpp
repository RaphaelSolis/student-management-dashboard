#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QLineEdit>
#include <QAction>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QAbstractItemDelegate>
#include <QHeaderView>
#include <QMessageBox>
#include <QLabel>
#include <QDialog>
#include <QIntValidator>
#include <QTextEdit>
#include <QListWidget>
#include <QStackedWidget>
#include <QTabBar>
#include <QFrame>
#include <QComboBox>
#include <QDateEdit>
#include <QTimeEdit>
#include <QScreen>
#include <QScrollArea>
#include <QStandardPaths>
#include <QSignalBlocker>
#include <QDoubleSpinBox>
#include <QKeyEvent>
#include <QLocale>
#include <QFileDialog>
#include <QPdfWriter>
#include <QPageLayout>
#include <QTextDocument>
#include <QSystemTrayIcon>
#include <QStyle>
#if defined(QT_PRINTSUPPORT_LIB) && !defined(Q_OS_ANDROID)
#include <QPrintDialog>
#include <QPrinter>
#endif
#ifdef V3_TABLET_UI
namespace Tablet {
    void prepareMain(QMainWindow* window);
    class Dialogs : public QObject {
    public:
        Dialogs() : QObject(nullptr) {}
        ~Dialogs() override = default;
    protected:
        bool eventFilter(QObject* object, QEvent* event) override;
    };
}
#endif
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QSaveFile>
#include <QLockFile>
#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QRandomGenerator>
#include <QDateTime>
#include <QTimer>
#include <QThread>
#include <QProgressBar>
#include <QCloseEvent>
#include <QScopedValueRollback>
#include <set>
#include <array>
#include <limits>
#include <optional>
#include <stdexcept>
#include <vector>
#include <sstream>
#include <algorithm>
#include <map>
#include <tuple>
#include <cmath>
#include <functional>
#include <iterator>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <csignal>
#include <exception>
#endif
namespace StartupTrace {
#ifdef Q_OS_WIN
    HANDLE logFile = INVALID_HANDLE_VALUE;
    void note(const char* message) {
        if (logFile == INVALID_HANDLE_VALUE) return;
        DWORD written;
        WriteFile(logFile, message, DWORD(lstrlenA(message)), &written, nullptr);
        WriteFile(logFile, "\r\n", 2, &written, nullptr);
        FlushFileBuffers(logFile);
    }
    LONG CALLBACK exception(EXCEPTION_POINTERS* information) {
        const DWORD code = information->ExceptionRecord->ExceptionCode;
        if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION
            || code == EXCEPTION_STACK_OVERFLOW || code == 0xC0000374 || code == 0xC0000409) {
            char line[512]{}; wsprintfA(line, "Windows exception: 0x%08lx", code); note(line);
            MEMORY_BASIC_INFORMATION memory{}; char module[MAX_PATH]{};
            const void* location = information->ExceptionRecord->ExceptionAddress;
            if (VirtualQuery(location, &memory, sizeof(memory))) {
                GetModuleFileNameA(HMODULE(memory.AllocationBase), module, MAX_PATH);
                const char* name = module;
                for (const char* p = module; *p; ++p) if (*p == '\\' || *p == '/') name = p + 1;
                const auto offset = reinterpret_cast<ULONG_PTR>(location) - reinterpret_cast<ULONG_PTR>(memory.AllocationBase);
                wsprintfA(line, "Crash location: %s + 0x%08lx%08lx", name, DWORD(offset >> 32), DWORD(offset)); note(line);
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    void aborted(int) { note("C runtime aborted the application."); }
    void terminated() { note("An uncaught C++ exception terminated the application."); std::abort(); }
    void start() {
        wchar_t path[32768]{};
        DWORD length = GetModuleFileNameW(nullptr, path, 32768);
        if (length && length < 32768) {
            wchar_t* filename = path;
            for (wchar_t* p = path; *p; ++p) if (*p == L'\\' || *p == L'/') filename = p + 1;
            if (filename - path + 32 < 32768) {
                lstrcpyW(filename, L"startup-diagnostic.log");
                logFile = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            }
        }
        if (logFile == INVALID_HANDLE_VALUE && GetTempPathW(32700, path)) {
            lstrcatW(path, L"StudentManagementV7-startup.log");
            logFile = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
        note("--- Starting Windows security-timer build ---");
        AddVectoredExceptionHandler(1, exception);
        std::signal(SIGABRT, aborted); std::set_terminate(terminated);
    }
#else
    void note(const char*) {}
    void start() {}
#endif
}

using namespace std;

enum UserRole { ROLE_HEAD, ROLE_PROFESSOR, ROLE_STUDENT };
constexpr int MAX_STUDENT_ID = 999999999;
constexpr const char* APP_VERSION = "7";
constexpr int WORKSHEET_DATA_VERSION = 5;
constexpr int PERIOD_WORKSHEET_DATA_VERSION = 6;
constexpr int STUDENT_DATA_VERSION = 7;
constexpr int TASK_DATA_VERSION = 5;

namespace Security {
#ifndef SECURITY_ITERATIONS
#define SECURITY_ITERATIONS 600000
#endif
    constexpr const char* PasswordRequirements = "Use 8 to 256 characters with an uppercase letter, a number, and a special character.";

    bool validPasswordLength(const QString& text) {
        const auto length = text.toUcs4().size();
        return length >= 8 && length <= 256;
    }

    bool validPassword(const QString& text) {
        const auto characters = text.toUcs4();
        if (characters.size() < 8 || characters.size() > 256) return false;
        bool uppercase = false, digit = false, special = false;
        for (const auto character : characters) {
            uppercase |= QChar::isUpper(character);
            digit |= QChar::isDigit(character);
            special |= QChar::isPunct(character) || QChar::isSymbol(character);
        }
        return uppercase && digit && special;
    }

    QString temporaryPassword() {
        return "T7!" + QString::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, '0');
    }

    QByteArray derive(const QByteArray& password, const QByteArray& salt, int rounds) {
        QMessageAuthenticationCode mac(QCryptographicHash::Sha256, password);
        mac.addData(salt + QByteArray("\0\0\0\1", 4));
        QByteArray u = mac.result(), result = u;
        char* combined = result.data();
        for (int i = 1; i < rounds; ++i) {
            mac.reset(); mac.addData(u); u = mac.result();
            const char* block = u.constData();
            for (int j = 0; j < result.size(); ++j) combined[j] ^= block[j];
        }
        return result;
    }

    class BusyDialog : public QDialog {
    public:
        BusyDialog() : QDialog(QApplication::activeWindow()) {
            setWindowTitle("Account Security"); setWindowModality(Qt::ApplicationModal);
            setWindowFlags(windowFlags() & ~Qt::WindowCloseButtonHint);
            auto layout = new QVBoxLayout(this);
            layout->addWidget(new QLabel("Please wait while account security is checked.", this));
            auto progress = new QProgressBar(this); progress->setRange(0, 0); layout->addWidget(progress);
        }
        void reject() override {}
        void closeEvent(QCloseEvent* event) override { event->ignore(); }
    };
    QByteArray calculate(const QByteArray& password, const QByteArray& salt, int rounds) {
        auto application = QCoreApplication::instance();
        if (!application || rounds <= 1000 || QThread::currentThread() != application->thread()) return derive(password, salt, rounds);
        StartupTrace::note("Security: preparing timer-driven hash.");
        QMessageAuthenticationCode mac(QCryptographicHash::Sha256, password);
        mac.addData(salt + QByteArray("\0\0\0\1", 4));
        QByteArray u = mac.result(), result = u;
        char* combined = result.data();
        int completed = 1;
        BusyDialog busy; QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, &busy, [&] {
            const int stop = min(rounds, completed + 1000);
            for (; completed < stop; ++completed) {
                mac.reset(); mac.addData(u); u = mac.result();
                const char* block = u.constData();
                for (int j = 0; j < result.size(); ++j) combined[j] ^= block[j];
            }
            if (completed == rounds) {
                timer.stop(); StartupTrace::note("Security: all hash rounds completed."); busy.accept();
            }
        });
        const bool quitOnClose = QApplication::quitOnLastWindowClosed();
        QApplication::setQuitOnLastWindowClosed(false);
        StartupTrace::note("Security: opening waiting dialog.");
        timer.start(0); busy.exec(); timer.stop();
        QApplication::setQuitOnLastWindowClosed(quitOnClose);
        if (completed != rounds) throw runtime_error("Account security was interrupted. Please try again.");
        StartupTrace::note("Security: waiting dialog finished.");
        return result;
    }

    bool isHash(const string& value) {
        const auto parts = QString::fromStdString(value).split('$');
        if (parts.size() != 4 || parts[0] != "pbkdf2-sha256") return false;
        bool ok = false; int rounds = parts[1].toInt(&ok);
        auto hex = [](const QString& text, int length) {
            if (text.size() != length) return false;
            for (QChar c : text) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            return true;
        };
        return ok && parts[1] == QString::number(rounds) && rounds >= SECURITY_ITERATIONS && rounds <= 1000000
            && hex(parts[2], 32) && hex(parts[3], 64);
    }

    string hash(const string& value) {
        StartupTrace::note("Security: generating random salt.");
        QByteArray salt(16, '\0');
        for (int i = 0; i < 16; i += 4) {
            quint32 random = QRandomGenerator::system()->generate();
            for (int j = 0; j < 4; ++j) salt[i+j] = char(random >> (8*j));
        }
        StartupTrace::note("Security: random salt ready.");
        return ("pbkdf2-sha256$" + QByteArray::number(SECURITY_ITERATIONS) + "$" + salt.toHex() + "$"
            + calculate(QByteArray::fromStdString(value), salt, SECURITY_ITERATIONS).toHex()).toStdString();
    }

    string answerText(const string& value) {
        return QString::fromStdString(value).trimmed().toCaseFolded().toStdString();
    }

    bool verify(const string& typed, const string& stored) {
        if (!isHash(stored)) return false;
        auto parts = QByteArray::fromStdString(stored).split('$');
        QByteArray actual = calculate(QByteArray::fromStdString(typed), QByteArray::fromHex(parts[2]), parts[1].toInt());
        QByteArray expected = QByteArray::fromHex(parts[3]);
        unsigned difference = 0;
        for (int i = 0; i < expected.size(); ++i) difference |= unsigned(static_cast<unsigned char>(actual[i] ^ expected[i]));
        return difference == 0;
    }
}

namespace Storage {
    QString lastError;
    struct Revision { bool valid = false; bool exists = false; QByteArray digest; bool json = false; };
    using Key = pair<QString, const void*>;
    map<Key, Revision> revisions;

    QString path(const string& filename) { return QFileInfo(QString::fromStdString(filename)).absoluteFilePath(); }
    bool fail(const QString& message) { lastError = message; return false; }
    bool report(QWidget* parent = nullptr) {
        QMessageBox::critical(parent, "Storage Error", lastError); return false;
    }

    bool read(const string& filename, QByteArray& data, const void* owner, bool allowMissing = false) {
        const QString name = path(filename); Revision revision;
        revisions[{name, owner}] = revision;
        revision.exists = QFileInfo::exists(name);
        if (!revision.exists) {
            if (!allowMissing) return fail("Missing file: " + name);
            data.clear(); revision.valid = true; revisions[{name, owner}] = revision; return true;
        }
        QFile file(name);
        if (!file.open(QIODevice::ReadOnly)) return fail("Cannot read " + name + ": " + file.errorString());
        data = file.readAll();
        if (file.error() != QFileDevice::NoError) return fail("Read failed: " + name);
        revision.valid = true;
        revision.json = data.trimmed().startsWith('{');
        revision.digest = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
        revisions[{name, owner}] = revision;
        return true;
    }

    bool invalid(const string& filename, const void* owner, const QString& detail) {
        revisions[{path(filename), owner}].valid = false;
        return fail(QString::fromStdString(filename) + ": " + detail + ". Original file was kept.");
    }

    bool write(const string& filename, const QByteArray& data, const void* owner) {
        const QString name = path(filename);
        QLockFile lock(name + ".lock");
        if (!lock.tryLock(0)) return fail("Another operation is using " + name);
        auto found = revisions.find({name, owner});
        bool exists = QFileInfo::exists(name);
        if (found == revisions.end()) {
            if (exists) return fail("Load this file successfully before saving: " + name);
        } else {
            if (!found->second.valid) return fail("Saving blocked after a failed load: " + name);
            if (exists != found->second.exists) return fail("File changed outside this window. Reopen the app: " + name);
            if (exists) {
                QFile file(name);
                if (!file.open(QIODevice::ReadOnly)) return fail("Cannot check " + name);
                auto digest = QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256);
                if (file.error() != QFileDevice::NoError || digest != found->second.digest)
                    return fail("File changed outside this window. Reopen the app: " + name);
            }
        }
        QSaveFile output(name); output.setDirectWriteFallback(false);
        if (!output.open(QIODevice::WriteOnly)) return fail("Cannot save " + name + ": " + output.errorString());
        if (output.write(data) != data.size()) { output.cancelWriting(); return fail("Write failed: " + name); }
        output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        if (!output.commit()) return fail("Save failed: " + name + ": " + output.errorString());
        revisions[{name, owner}] = {true, true, QCryptographicHash::hash(data, QCryptographicHash::Sha256), data.trimmed().startsWith('{')};
        return true;
    }

    bool needsMigration(const string& filename, const void* owner) {
        auto found = revisions.find({path(filename), owner});
        return found != revisions.end() && found->second.valid && !found->second.json;
    }

    bool exportFile(const string& filename, const QByteArray& data) {
        QByteArray previous; int owner = 0;
        if (!read(filename, previous, &owner, true)) return false;
        bool saved = write(filename, data, &owner);
        revisions.erase({path(filename), &owner}); return saved;
    }

    bool integer(const string& text, int& value, int maximum = numeric_limits<int>::max()) {
        if (text.empty()) return false;
        for (char c : text) if (c < '0' || c > '9') return false;
        bool ok; qlonglong number = QString::fromStdString(text).toLongLong(&ok);
        if (!ok || number <= 0 || number > maximum) return false;
        value = int(number); return true;
    }
    bool grade(double value) { return isfinite(value) && (value == 0 || (value >= 1 && value <= 5)); }
    bool number(const string& text, double& value) {
        if (text.empty() || QString::fromStdString(text).trimmed().toStdString() != text) return false;
        bool ok; value = QString::fromStdString(text).toDouble(&ok); return ok && grade(value);
    }
    bool jsonInteger(const QJsonValue& input, int& value) {
        if (!input.isDouble()) return false;
        double n = input.toDouble();
        if (!isfinite(n) || n <= 0 || n > numeric_limits<int>::max() || floor(n) != n) return false;
        value = int(n); return true;
    }
    bool integerField(const QJsonObject& row, const char* key, int& value, int fallback, int minimum, int maximum) {
        value = fallback;
        if (!row.contains(key)) return true;
        const auto field = row.value(key);
        if (!field.isDouble()) return false;
        const double number = field.toDouble();
        if (!isfinite(number) || floor(number) != number || number < minimum || number > maximum) return false;
        value = int(number); return true;
    }
    vector<string> split(const string& line, char delimiter) {
        vector<string> fields; size_t start = 0;
        while (true) {
            size_t end = line.find(delimiter, start);
            fields.push_back(line.substr(start, end == string::npos ? end : end-start));
            if (end == string::npos) return fields;
            start = end + 1;
        }
    }
    bool text(const string& value) { return !QString::fromStdString(value).trimmed().isEmpty(); }
    string stringValue(const QJsonObject& row, const char* key) { return row.value(key).toString().toStdString(); }
    bool strings(const QJsonObject& row, initializer_list<const char*> fields) {
        for (auto key : fields) if (!row.value(key).isString()) return false;
        return true;
    }

    QByteArray document(const QString& kind, const QJsonArray& records) {
        return QJsonDocument(QJsonObject{{"version", 4}, {"kind", kind}, {"records", records}}).toJson();
    }
    bool records(const QByteArray& data, const QString& kind, QJsonArray& rows, QJsonObject* root = nullptr,
                 int currentVersion = 4) {
        QJsonParseError error; auto doc = QJsonDocument::fromJson(data, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return false;
        auto object = doc.object();
        const int version = object.value("version").toInt();
        if (version < 4 || version > currentVersion || object.value("version") != QJsonValue(version)
            || object.value("kind") != QJsonValue(kind) || !object.value("records").isArray()) return false;
        rows = object.value("records").toArray();
        if (root) *root = object;
        return true;
    }
    bool isJson(const QByteArray& data) { return data.trimmed().startsWith('{') || data.trimmed().startsWith('['); }

    string csv(const string& text) {
        string result = "\"";
        for (char c : text) { result += c; if (c == '"') result += '"'; }
        return result + "\"";
    }
    string taskFilename(UserRole role, int id, const string& username);
}

struct MasterSubject {
    string code;
    int units;
    int semester = 1;
    int year = 0;
};

inline QString yearText(int year) {
    static const QStringList levels{"1st Year", "2nd Year", "3rd Year", "4th Year"};
    return year >= 1 && year <= 4 ? levels[year - 1] : "Unassigned";
}
inline QComboBox* makeYearCombo(QWidget* parent, int year = 1) {
    auto* combo = new QComboBox(parent);
    for (int level = 1; level <= 4; ++level) combo->addItem(yearText(level), level);
    combo->setCurrentIndex(clamp(year, 1, 4) - 1); return combo;
}
inline vector<MasterSubject> curriculumForYear(const vector<MasterSubject>& catalog, int year) {
    set<pair<int, string>> assigned;
    for (const auto& subject : catalog) if (subject.year == year) assigned.insert({subject.semester, subject.code});
    vector<MasterSubject> result;
    for (const auto& subject : catalog)
        if (subject.year == year || (subject.year == 0 && !assigned.count({subject.semester, subject.code}))) result.push_back(subject);
    return result;
}

inline QString semesterText(int semester) { return semester == 2 ? "2nd Semester" : "1st Semester"; }

inline QComboBox* makeSemesterCombo(QWidget* parent, int semester = 1) {
    auto* combo = new QComboBox(parent);
    combo->addItem("1st Semester", 1); combo->addItem("2nd Semester", 2);
    combo->setCurrentIndex(semester - 1);
    return combo;
}

inline QString normalizeProgram(const QString& value) { return value.trimmed().toUpper(); }
inline QString normalizeSection(const QString& value) {
    const QString section = value.trimmed().toUpper();
    static const QRegularExpression allowed("^[A-Z0-9]{1,8}$");
    if (!allowed.match(section).hasMatch()) return {};
    static const QRegularExpression numeric("^[0-9]+$");
    if (numeric.match(section).hasMatch()) {
        bool ok = false; int number = section.toInt(&ok);
        return ok && number > 0 && number <= 99 ? QString::number(number).rightJustified(2, '0') : QString();
    }
    return section;
}
inline QString classGroupCode(const QString& program, int year, const QString& section) {
    const QString code = normalizeProgram(program), groupSection = normalizeSection(section);
    static const QRegularExpression allowed("^[A-Z][A-Z0-9]{0,15}$");
    if (!allowed.match(code).hasMatch() || year < 1 || year > 6 || groupSection.isEmpty()) return {};
    return code + "-" + QString::number(year) + "-" + groupSection;
}
struct ClassGroup {
    string program; int year = 0; string section;
    QString code() const { return classGroupCode(QString::fromStdString(program), year, QString::fromStdString(section)); }
};

struct TodoItem {
    string task;
    string priority;
    string course;
    QDate dueDate;
    int semester = 0;
    QTime dueTime;
    int alertsReached = 0;

    QDateTime deadline() const {
        if (!dueDate.isValid() || !dueTime.isValid()) return {};
        const QDateTime dateTime(dueDate, dueTime);
        return dateTime.date() == dueDate && dateTime.time() == dueTime ? dateTime : QDateTime();
    }
};

namespace Reminders {
    constexpr array<int, 3> alertMinutes{30, 15, 0};

    QDateTime alertTime(const QDateTime& deadline, int index) {
        return deadline.addSecs(-60 * alertMinutes[index]);
    }

    int elapsedAlerts(const QDateTime& deadline, const QDateTime& now) {
        int reached = 0;
        if (deadline.isValid()) {
            while (reached < int(alertMinutes.size()) && alertTime(deadline, reached) <= now) ++reached;
        }
        return reached;
    }
}

struct CourseGrade {
    double midterm = 0.0;
    double finalGrade = 0.0;
    optional<double> subjectGrade = nullopt;

    double getSubjectGrade() const {
        if (subjectGrade) return *subjectGrade;
        if (midterm > 0 && finalGrade > 0) return (midterm + finalGrade) / 2.0;
        if (midterm > 0) return midterm;
        if (finalGrade > 0) return finalGrade;
        return 0.0;
    }
};

struct AcademicYearRecord {
    vector<MasterSubject> catalog;
    map<pair<int, string>, CourseGrade> grades;
    string program, section;
};

struct ProfAccount {
    string password, secQuestion, secAnswer;
    bool firstLogin = true, recoveryConfigured = false;
    ProfAccount(string pass = "", bool first = true, string question = "", string answer = "", bool stored = false, bool ready = true)
        : password(pass.empty() ? "" : (stored ? pass : Security::hash(pass))), secQuestion(question),
          secAnswer(answer.empty() ? "" : (stored ? answer : Security::hash(Security::answerText(answer)))), firstLogin(first),
          recoveryConfigured(ready && !first && !question.empty() && !answer.empty()) {}
    bool hasRecovery() const { return recoveryConfigured && !firstLogin && !QString::fromStdString(secQuestion).trimmed().isEmpty() && Security::isHash(secAnswer); }
};

struct HeadAccount {
    string password, question, answer;
    bool firstLogin = true, recoveryConfigured = false;
};

inline QString fmtGwa(double val) {
    return (val > 0) ? QString::number(val, 'f', 2) : "N/A";
}

namespace Grading {
    enum Category { Quiz, MidtermExam, FinalExam, PerformanceTask, Attendance, CategoryCount };
    enum Period { Midterm, Finals, PeriodCount };
    const array<QString, CategoryCount> categoryNames{
        "Quiz", "Midterm Exam", "Final Exam", "Performance Task / Activity", "Attendance"
    };
    const array<QString, PeriodCount> periodNames{"Midterm", "Finals"};

    constexpr Category examFor(Period period) { return period == Midterm ? MidtermExam : FinalExam; }
    constexpr bool isExam(Category category) { return category == MidtermExam || category == FinalExam; }

    struct Criteria {
        double quizzes = 15, exams = 40, performance = 30, attendance = 15;
        double midterm = 40, finals = 60;

        bool valid() const {
            const array<double, 6> weights{quizzes, exams, performance, attendance, midterm, finals};
            return all_of(weights.begin(), weights.end(), [](double weight) {
                return isfinite(weight) && weight >= 0 && weight <= 100;
            }) && abs(quizzes + exams + performance + attendance - 100) < 1e-6
               && abs(midterm + finals - 100) < 1e-6;
        }
    };

    enum AttendanceMark { Present, Absent, NoResponse, Late, AttendanceMarkCount };
    const array<QString, AttendanceMarkCount> attendanceCodes{"", "A", "NR", "L"};

    optional<AttendanceMark> attendanceMark(const QString& code) {
        const auto found = find(attendanceCodes.begin(), attendanceCodes.end(), code);
        if (found == attendanceCodes.end()) return nullopt;
        return static_cast<AttendanceMark>(distance(attendanceCodes.begin(), found));
    }

    struct AttendanceMeeting {
        QDate date;
        array<double, AttendanceMarkCount - 1> credit{0, 0, 50};
        map<int, AttendanceMark> marks;

        bool valid() const {
            return date.isValid() && all_of(credit.begin(), credit.end(), [](double percent) {
                return isfinite(percent) && percent >= 0 && percent <= 100;
            });
        }

        optional<double> score(int id, double total) const {
            const auto mark = marks.find(id);
            if (mark == marks.end()) return nullopt;
            if (mark->second == Present) return total;
            return total * (credit[mark->second - 1] / 100);
        }
    };

    struct Assessment {
        Category category;
        QString name;
        double total;
        Period period;
        optional<AttendanceMeeting> attendance = nullopt;
    };

    using Scores = vector<optional<double>>;

    bool hasScores(const Scores& scores) {
        return any_of(scores.begin(), scores.end(), [](const auto& score) { return score.has_value(); });
    }

    QString pointsText(double points) {
        return QString::number(points, 'g', QLocale::FloatingPointShortest);
    }

    bool validScore(double score, double total) {
        return isfinite(score) && score >= 0 && score <= total;
    }

    constexpr double percentageTolerance = 1e-10;

    double toGrade(double percentage) {
        const double score = percentage + percentageTolerance;
        return score >= 97 ? 1.00 : score >= 94 ? 1.25 : score >= 91 ? 1.50 : score >= 88 ? 1.75
             : score >= 85 ? 2.00 : score >= 82 ? 2.25 : score >= 79 ? 2.50 : score >= 76 ? 2.75
             : score >= 75 ? 3.00 : 5.00;
    }

    QString percentageText(optional<double> percentage) {
        if (!percentage) return "N/A";
        const double hundredths = floor(clamp(*percentage + percentageTolerance, 0.0, 100.0) * 100);
        return QString::number(hundredths / 100, 'f', 2) + "%";
    }

    struct Percentages {
        array<optional<double>, PeriodCount> periods{};
        optional<double> subject;

        CourseGrade grades() const {
            auto grade = [](optional<double> score) { return score ? toGrade(*score) : 0.0; };
            return {grade(periods[Midterm]), grade(periods[Finals]), grade(subject)};
        }
    };

    struct Points {
        double scale = 0, earned = 0, possible = 0;
        bool missing = false;

        void add(double total, optional<double> score) {
            if (total > scale) {
                earned *= scale / total;
                possible *= scale / total;
                scale = total;
            }
            earned += score.value_or(0) / scale;
            possible += total / scale;
            missing |= !score;
        }

        optional<double> weighted(double weight) const {
            if (weight == 0) return 0;
            if (missing || possible == 0) return nullopt;
            return earned / possible * weight;
        }
    };

    struct Worksheet {
        Criteria criteria;
        vector<Assessment> assessments;
        map<int, Scores> scores;
        set<int> pendingAttendance;

        optional<double> score(int id, size_t column) const {
            const auto& item = assessments[column];
            if (item.attendance) return item.attendance->score(id, item.total);
            const auto row = scores.find(id);
            return row == scores.end() ? nullopt : row->second[column];
        }

        bool hasStudentScores(int id) const {
            return scores.count(id) || any_of(assessments.begin(), assessments.end(), [id](const Assessment& item) {
                return item.attendance && item.attendance->marks.count(id);
            });
        }

        void removeStudent(int id) {
            scores.erase(id);
            pendingAttendance.erase(id);
            for (auto& item : assessments)
                if (item.attendance) item.attendance->marks.erase(id);
        }

        void addAssessment(Assessment assessment) {
            assessments.push_back(std::move(assessment));
            for (auto& row : scores) row.second.push_back(nullopt);
        }

        void removeAssessment(size_t column) {
            assessments.erase(assessments.begin() + column);
            for (auto it = scores.begin(); it != scores.end();) {
                auto& entries = it->second;
                entries.erase(entries.begin() + column);
                if (hasScores(entries)) ++it;
                else it = scores.erase(it);
            }
        }

        optional<Percentages> calculatePercentages(int id) const {
            if (!hasStudentScores(id)) return nullopt;

            using CategoryPoints = array<Points, CategoryCount>;
            array<CategoryPoints, PeriodCount> periodPoints{};
            CategoryPoints semesterPoints{};
            for (size_t i = 0; i < assessments.size(); ++i) {
                const auto& item = assessments[i];
                const auto earned = score(id, i);
                periodPoints[item.period][item.category].add(item.total, earned);
                if (!isExam(item.category)) semesterPoints[item.category].add(item.total, earned);
            }
            auto nonExamPoints = [&](const CategoryPoints& points) -> optional<double> {
                const auto quiz = points[Quiz].weighted(criteria.quizzes);
                const auto task = points[PerformanceTask].weighted(criteria.performance);
                const auto attendance = points[Attendance].weighted(criteria.attendance);
                if (!quiz || !task || !attendance) return nullopt;
                return *quiz + *task + *attendance;
            };
            auto periodPercentage = [&](Period period) -> optional<double> {
                const auto& points = periodPoints[period];
                const auto work = nonExamPoints(points);
                const auto exam = points[examFor(period)].weighted(criteria.exams);
                if (!work || !exam) return nullopt;
                return *work + *exam;
            };

            const auto work = nonExamPoints(semesterPoints);
            const auto midterm = periodPoints[Midterm][MidtermExam].weighted(criteria.exams * criteria.midterm / 100);
            const auto finals = periodPoints[Finals][FinalExam].weighted(criteria.exams * criteria.finals / 100);
            Percentages result{{periodPercentage(Midterm), periodPercentage(Finals)}, nullopt};
            if (work && midterm && finals) result.subject = *work + *midterm + *finals;
            return result;
        }

        optional<double> attendancePercentage(int id, Period period) const {
            Points meetings;
            for (const auto& item : assessments)
                if (item.attendance && item.period == period)
                    meetings.add(item.total, item.attendance->score(id, item.total));
            return meetings.weighted(100);
        }

        CourseGrade calculate(int id) const {
            const auto result = calculatePercentages(id);
            return result ? result->grades() : CourseGrade{};
        }
    };

    using Worksheets = map<tuple<int, QString, int, string>, Worksheet>;
    using WorksheetDrafts = map<string, Worksheet>;
}

inline void styleBtn(QPushButton* btn, const QString& bg, const QString& fg = "#000", int padding = 12) {
    btn->setMinimumHeight(46);
    btn->setStyleSheet(QString("background-color: %1; color: %2; font-weight: bold; padding: %3px; border-radius: 6px;").arg(bg, fg).arg(padding));
}

inline void applyGlobalDarkTheme() {
    const QString theme = QStringLiteral(R"(
        QWidget { background-color: #121218; color: #e0e0e0; font-family: 'Segoe UI', sans-serif; font-size: 18px; }
        QLineEdit, QComboBox, QDateEdit, QTimeEdit { background-color: #1e1e2d; border: 1px solid #33334d; border-radius: 6px; padding: 10px; min-height: 26px; color: #fff; }
        QLineEdit:focus, QComboBox:focus, QDateEdit:focus, QTimeEdit:focus { border: 1px solid #00d2ff; }
        QPushButton { min-height: 26px; }
        QTableWidget, QListWidget { background-color: #1e1e2d; border: 1px solid #2a2a3c; border-radius: 8px; gridline-color: #2a2a3c; color: #fff; }
        QHeaderView::section { background-color: #252538; color: #00d2ff; font-weight: bold; border: none; padding: 10px; }
        QCalendarWidget QAbstractItemView { background-color: #1e1e2d; color: #fff; selection-background-color: #00d2ff; selection-color: #000; }
        QTableWidget::item:selected { background-color: #00d2ff; color: #000; }
        QDialog { background-color: #1a1a24; }
    )");
    if (qApp && qApp->styleSheet() != theme) qApp->setStyleSheet(theme);
}

struct AcademicSummary {
    int recorded = 0, failures = 0;
    string status(bool detailed = false) const {
        if (!recorded) return "PENDING / NO GRADES";
        if (failures > 3) return "FAILED";
        if (failures) return "ACADEMIC WARNING";
        return detailed ? "PASSED (Good Standing)" : "PASSED";
    }
};

struct GradeText { QString midterm, finalGrade, subject; };
inline GradeText gradeText(const CourseGrade& grade) {
    return {fmtGwa(grade.midterm), fmtGwa(grade.finalGrade), fmtGwa(grade.getSubjectGrade())};
}

inline QPushButton* makeButton(const QString& text, QWidget* parent, const QString& color,
                              const QString& foreground = "#000", int padding = 12) {
    auto* button = new QPushButton(text, parent);
    styleBtn(button, color, foreground, padding);
    return button;
}

inline QLineEdit* makeSecretInput(QWidget* parent) {
    auto* input = new QLineEdit(parent);
    input->setEchoMode(QLineEdit::Password);
    input->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase);
    return input;
}

inline QIcon passwordEyeIcon(bool revealed) {
    QPixmap icon(48, 48);
    icon.setDevicePixelRatio(2);
    icon.fill(Qt::transparent);
    QPainter painter(&icon);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(QColor("#e0e0e0"), 1.7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    QPainterPath eye;
    eye.moveTo(2, 12);
    eye.cubicTo(7, 5, 17, 5, 22, 12);
    eye.cubicTo(17, 19, 7, 19, 2, 12);
    painter.drawPath(eye);
    painter.drawEllipse(QPointF(12, 12), 2.7, 2.7);
    if (revealed) painter.drawLine(QPointF(4, 4), QPointF(20, 20));
    painter.end();
    return QIcon(icon);
}

inline QLineEdit* makePasswordInput(QWidget* parent) {
    auto* input = makeSecretInput(parent);
    auto* visibility = input->addAction(passwordEyeIcon(false), QLineEdit::TrailingPosition);
    visibility->setCheckable(true);
    visibility->setText("Show password");
    visibility->setToolTip("Show password");
    QObject::connect(visibility, &QAction::toggled, input, [input, visibility](bool revealed) {
        input->setEchoMode(revealed ? QLineEdit::Normal : QLineEdit::Password);
        visibility->setIcon(passwordEyeIcon(revealed));
        const QString label = revealed ? "Hide password" : "Show password";
        visibility->setText(label);
        visibility->setToolTip(label);
    });
    return input;
}

inline void addPasswordRequirements(QVBoxLayout* layout, QWidget* parent) {
    auto* hint = new QLabel(Security::PasswordRequirements, parent);
    hint->setWordWrap(true);
    layout->addWidget(hint);
}

inline QPushButton* addDialogButtons(QDialog* dialog, QVBoxLayout* layout, const QString& saveText) {
    auto* buttons = new QHBoxLayout;
    auto* save = makeButton(saveText, dialog, "#00d2ff");
    auto* cancel = makeButton("Cancel", dialog, "#33334d", "#fff");
    buttons->addWidget(cancel); buttons->addWidget(save); layout->addLayout(buttons);
    QObject::connect(cancel, &QPushButton::clicked, dialog, &QDialog::reject);
    return save;
}

inline void prepareTable(QTableWidget* table, const QStringList& headers, bool readOnly = false) {
    table->setColumnCount(headers.size()); table->setHorizontalHeaderLabels(headers);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setMinimumSectionSize(72);
    table->verticalHeader()->setDefaultSectionSize(48);
    table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    table->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    if (readOnly) table->setEditTriggers(QAbstractItemView::NoEditTriggers);
}

inline QTableWidgetItem* readOnlyItem(const QString& text) {
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}

class Student {
private:
    int id;
    string name;
    int year = 0;
    string section, program;
    double gwa;
    double midtermGwa;
    double finalsGwa;
    string password;
    bool firstLogin;
    bool recoveryConfigured;
    string secQuestion;
    string secAnswer;
    map<pair<int, string>, CourseGrade> grades;
    map<int, AcademicYearRecord> academicYears;

public:
    Student(int sId, string sName, double sGwa, string sPass,
            bool fLogin = true, string q = "", string a = "", bool stored = false, bool ready = true)
        : id(sId), name(sName), gwa(sGwa), midtermGwa(0.0), finalsGwa(0.0),
          password(stored ? sPass : Security::hash(sPass)),
          firstLogin(fLogin), recoveryConfigured(ready && !fLogin && !q.empty() && !a.empty()),
          secQuestion(q), secAnswer(a.empty() ? "" : (stored ? a : Security::hash(Security::answerText(a)))) {}

    int getId() const { return id; }
    const string& getName() const { return name; }
    int getYear() const { return year; }
    const string& getSection() const { return section; }
    void setYearSection(int value, const string& text) { year = value; section = text; }
    const string& getProgram() const { return program; }
    QString getClassGroup() const { return classGroupCode(QString::fromStdString(program), year, QString::fromStdString(section)); }
    void setClassGroup(int level, const string& courseProgram, const string& classSection) {
        year = level; program = normalizeProgram(QString::fromStdString(courseProgram)).toStdString();
        section = normalizeSection(QString::fromStdString(classSection)).toStdString();
    }
    double getGwa() const { return gwa; }
    double getMidtermGwa() const { return midtermGwa; }
    double getFinalsGwa() const { return finalsGwa; }
    const string& getPassword() const { return password; }
    bool isFirstLogin() const { return firstLogin; }
    const string& getSecQuestion() const { return secQuestion; }
    const string& getSecAnswer() const { return secAnswer; }
    const map<pair<int, string>, CourseGrade>& getGrades() const { return grades; }
    const map<int, AcademicYearRecord>& getAcademicYears() const { return academicYears; }
    void setAcademicYearRecord(int level, const AcademicYearRecord& record) { academicYears[level] = record; }

    int gradeYear() const { return year > 0 ? year : 1; }
    vector<MasterSubject> catalogForYear(int level, const vector<MasterSubject>& currentCatalog) const {
        if (level == gradeYear()) return curriculumForYear(currentCatalog, level);
        const auto found = academicYears.find(level);
        return found == academicYears.end() ? vector<MasterSubject>() : curriculumForYear(found->second.catalog, level);
    }
    Student forAcademicYear(int level, const vector<MasterSubject>& currentCatalog, int semester) const {
        Student view = *this;
        if (level != gradeYear()) {
            const auto found = academicYears.find(level);
            view.grades = found == academicYears.end() ? map<pair<int, string>, CourseGrade>() : found->second.grades;
            view.program = found == academicYears.end() ? string() : found->second.program;
            view.section = found == academicYears.end() ? string() : found->second.section;
            view.year = level;
        }
        view.recalculateGWA(catalogForYear(level, currentCatalog), semester);
        return view;
    }
    void changeGradeYear(int level, const vector<MasterSubject>& currentCatalog) {
        if (level == gradeYear()) return;
        academicYears[gradeYear()] = {curriculumForYear(currentCatalog, gradeYear()), grades, program, section};
        const auto found = academicYears.find(level);
        grades = found == academicYears.end() ? map<pair<int, string>, CourseGrade>() : found->second.grades;
    }

    const CourseGrade& gradeFor(const string& code, int semester = 1) const {
        static const CourseGrade missing;
        auto found = grades.find({semester, code});
        return found == grades.end() ? missing : found->second;
    }
    AcademicSummary academicSummary(const vector<MasterSubject>& catalog, int semester = 1) const {
        AcademicSummary summary;
        for (const auto& subject : curriculumForYear(catalog, gradeYear())) {
            if (subject.semester != semester) continue;
            double grade = gradeFor(subject.code, semester).getSubjectGrade();
            if (grade > 0) { ++summary.recorded; if (grade > 3.0) ++summary.failures; }
        }
        return summary;
    }

    void setName(const string& newName) { name = newName; }
    void setPassword(const string& newPass) { password = Security::hash(newPass); }
    void setFirstLogin(bool status) { firstLogin = status; }
    void setSecurityQA(const string& q, const string& a) {
        secQuestion = q; secAnswer = Security::hash(Security::answerText(a)); recoveryConfigured = true;
    }
    bool hasRecovery() const { return recoveryConfigured && !firstLogin && !QString::fromStdString(secQuestion).trimmed().isEmpty() && Security::isHash(secAnswer); }
    void setCourseGrade(const string& code, const CourseGrade& grade, int semester = 1) { grades[{semester, code}] = grade; }
    void removeGrade(const string& code, int semester = 1) { grades.erase({semester, code}); }

    void recalculateGWA(const vector<MasterSubject>& catalog, int semester = 1) {
        double totalSubject = 0, totalMidterm = 0, totalFinal = 0;
        double unitsSubject = 0, unitsMidterm = 0, unitsFinal = 0;
        for (const auto& sub : curriculumForYear(catalog, gradeYear())) {
            if (sub.units <= 0 || sub.semester != semester) continue;
            const auto& grade = gradeFor(sub.code, semester);
            if (grade.midterm > 0) { totalMidterm += grade.midterm * sub.units; unitsMidterm += sub.units; }
            if (grade.finalGrade > 0) { totalFinal += grade.finalGrade * sub.units; unitsFinal += sub.units; }
            double subject = grade.getSubjectGrade();
            if (subject > 0) { totalSubject += subject * sub.units; unitsSubject += sub.units; }
        }
        midtermGwa = unitsMidterm > 0 ? totalMidterm / unitsMidterm : 0.0;
        finalsGwa = unitsFinal > 0 ? totalFinal / unitsFinal : 0.0;
        gwa = unitsSubject > 0 ? totalSubject / unitsSubject : 0.0;
    }
};

struct FileIO {
    static bool readCourseGrade(const QJsonObject& row, CourseGrade& grade) {
        if (!row.value("midterm").isDouble() || !row.value("final").isDouble()) return false;
        grade = {row.value("midterm").toDouble(), row.value("final").toDouble()};
        if (row.contains("subject")) {
            if (!row.value("subject").isDouble()) return false;
            grade.subjectGrade = row.value("subject").toDouble();
        }
        return validCourseGrade(grade);
    }

    static bool validCourseGrade(const CourseGrade& grade) {
        return Storage::grade(grade.midterm) && Storage::grade(grade.finalGrade)
            && (!grade.subjectGrade || Storage::grade(*grade.subjectGrade));
    }

    static QJsonObject writeCourseGrade(const pair<int, string>& key, const CourseGrade& grade) {
        QJsonObject row{{"code", QString::fromStdString(key.second)}, {"semester", key.first},
                        {"midterm", grade.midterm}, {"final", grade.finalGrade}};
        if (grade.subjectGrade) row.insert("subject", *grade.subjectGrade);
        return row;
    }

    static bool validWorksheetKey(int year, const QString& group, int semester, const string& code) {
        if (year < 1 || year > 6 || semester < 1 || semester > 2 || !Storage::text(code)) return false;
        if (group == "__legacy__") return true;
        const auto parts = group.split('-');
        return parts.size() == 3 && classGroupCode(parts[0], year, parts[2]) == group;
    }

    static bool validAssessment(const Grading::Assessment& item) {
        return item.category >= 0 && item.category < Grading::CategoryCount
            && item.period >= 0 && item.period < Grading::PeriodCount
            && (!Grading::isExam(item.category) || item.category == Grading::examFor(item.period))
            && !item.name.trimmed().isEmpty() && isfinite(item.total) && item.total > 0
            && (!item.attendance || (item.category == Grading::Attendance && item.attendance->valid()));
    }

    static bool loadAttendance(const QJsonValue& value, const set<int>& ids, Grading::AttendanceMeeting& meeting) {
        if (!value.isObject()) return false;
        const auto object = value.toObject();
        if (!object.value("date").isString() || !object.value("credit").isArray() || !object.value("marks").isArray())
            return false;
        meeting.date = QDate::fromString(object.value("date").toString(), Qt::ISODate);
        const auto credit = object.value("credit").toArray();
        if (credit.size() != int(meeting.credit.size())) return false;
        for (int i = 0; i < credit.size(); ++i) {
            if (!credit[i].isDouble()) return false;
            meeting.credit[i] = credit[i].toDouble();
        }
        for (const auto& value : object.value("marks").toArray()) {
            if (!value.isObject()) return false;
            const auto row = value.toObject();
            int id;
            if (!Storage::jsonInteger(row.value("id"), id) || !ids.count(id) || !row.value("code").isString())
                return false;
            const auto mark = Grading::attendanceMark(row.value("code").toString());
            if (!mark || !meeting.marks.emplace(id, *mark).second) return false;
        }
        return meeting.valid();
    }

    static bool saveAttendance(const Grading::AttendanceMeeting& meeting, const set<int>& ids, QJsonObject& assessment) {
        QJsonArray credit, marks;
        for (double percent : meeting.credit) credit.append(percent);
        for (const auto& [id, mark] : meeting.marks) {
            if (!ids.count(id) || mark < Grading::Present || mark >= Grading::AttendanceMarkCount)
                return Storage::fail("Invalid attendance record; save cancelled");
            marks.append(QJsonObject{{"id", id}, {"code", Grading::attendanceCodes[mark]}});
        }
        assessment.insert("attendance", QJsonObject{
            {"date", meeting.date.toString(Qt::ISODate)}, {"credit", credit}, {"marks", marks}});
        return true;
    }

    static bool loadWorksheets(const QJsonObject& root, const set<int>& ids, Grading::Worksheets& sheets) {
        if (!root.contains("worksheets")) return true;
        if (!root.value("worksheets").isArray()) return false;
        const bool legacyWorksheet = root.value("version").toInt() < PERIOD_WORKSHEET_DATA_VERSION;
        for (const auto& value : root.value("worksheets").toArray()) {
            if (!value.isObject()) return false;
            const auto row = value.toObject();
            const QString group = row.value("group").toString();
            const string code = Storage::stringValue(row, "code");
            int year, semester;
            if (!Storage::jsonInteger(row.value("year"), year) || !Storage::jsonInteger(row.value("semester"), semester)
                || !validWorksheetKey(year, group, semester, code) || !row.value("weights").isObject()
                || !row.value("assessments").isArray() || !row.value("scores").isArray()) return false;
            const auto weights = row.value("weights").toObject();
            for (const auto* key : {"quizzes", "exams", "performance", "attendance", "midterm", "finals"})
                if (!weights.value(key).isDouble()) return false;
            Grading::Worksheet sheet;
            sheet.criteria = {weights.value("quizzes").toDouble(), weights.value("exams").toDouble(),
                weights.value("performance").toDouble(), weights.value("attendance").toDouble(),
                weights.value("midterm").toDouble(), weights.value("finals").toDouble()};
            if (!sheet.criteria.valid()) return false;
            const auto assessments = row.value("assessments").toArray();
            vector<int> sourceColumns;
            set<pair<Grading::Period, QDate>> attendanceDates;
            for (int column = 0; column < assessments.size(); ++column) {
                const auto itemValue = assessments.at(column);
                if (!itemValue.isObject()) return false;
                const auto item = itemValue.toObject();
                int category, period;
                if (!item.value("category").isDouble() || !Storage::integerField(item, "category", category, 0, 0, Grading::CategoryCount - 1))
                    return false;
                if (legacyWorksheet) period = category == Grading::FinalExam ? Grading::Finals : Grading::Midterm;
                else if (!item.contains("period")
                         || !Storage::integerField(item, "period", period, 0, 0, Grading::PeriodCount - 1)) return false;
                Grading::Assessment assessment{static_cast<Grading::Category>(category),
                    item.value("name").toString(), item.value("total").toDouble(), static_cast<Grading::Period>(period)};
                if (item.contains("attendance")) {
                    if (legacyWorksheet || !loadAttendance(item.value("attendance"), ids, assessment.attendance.emplace())
                        || !attendanceDates.emplace(assessment.period, assessment.attendance->date).second)
                        return false;
                }
                if (!validAssessment(assessment)) return false;
                sheet.assessments.push_back(assessment);
                sourceColumns.push_back(column);
                if (legacyWorksheet && !Grading::isExam(assessment.category)) {
                    assessment.period = Grading::Finals;
                    sheet.assessments.push_back(std::move(assessment));
                    sourceColumns.push_back(column);
                }
            }
            for (const auto& scoreValue : row.value("scores").toArray()) {
                if (!scoreValue.isObject()) return false;
                const auto scoreRow = scoreValue.toObject();
                int id;
                if (!Storage::jsonInteger(scoreRow.value("id"), id) || !ids.count(id) || !scoreRow.value("points").isArray()) return false;
                const auto points = scoreRow.value("points").toArray();
                if (points.size() != assessments.size()) return false;
                Grading::Scores scores(sourceColumns.size());
                for (size_t i = 0; i < sourceColumns.size(); ++i) {
                    const auto value = points.at(sourceColumns[i]);
                    if (value.isNull()) continue;
                    if (sheet.assessments[i].attendance || !value.isDouble()
                        || !Grading::validScore(value.toDouble(), sheet.assessments[i].total)) return false;
                    scores[i] = value.toDouble();
                }
                if (!Grading::hasScores(scores) || !sheet.scores.emplace(id, std::move(scores)).second) return false;
            }
            if (row.contains("pendingAttendance")) {
                if (!row.value("pendingAttendance").isArray()) return false;
                for (const auto& value : row.value("pendingAttendance").toArray()) {
                    int id;
                    if (!Storage::jsonInteger(value, id) || !ids.count(id) || !sheet.pendingAttendance.insert(id).second)
                        return false;
                }
            }
            if (!sheets.emplace(make_tuple(year, group, semester, code), std::move(sheet)).second) return false;
        }
        return true;
    }

    static bool saveWorksheets(const Grading::Worksheets& sheets, const set<int>& ids, QJsonArray& worksheets) {
        for (const auto& entry : sheets) {
            const auto& [year, group, semester, code] = entry.first;
            const auto& sheet = entry.second;
            const auto& w = sheet.criteria;
            if (!validWorksheetKey(year, group, semester, code) || !w.valid())
                return Storage::fail("Invalid grading worksheet; save cancelled");
            QJsonArray assessments, scores;
            set<pair<Grading::Period, QDate>> attendanceDates;
            for (const auto& item : sheet.assessments) {
                if (!validAssessment(item)) return Storage::fail("Invalid assessment; save cancelled");
                QJsonObject assessment{{"category", int(item.category)}, {"name", item.name},
                    {"total", item.total}, {"period", int(item.period)}};
                if (item.attendance) {
                    if (!attendanceDates.emplace(item.period, item.attendance->date).second)
                        return Storage::fail("Duplicate attendance date; save cancelled");
                    if (!saveAttendance(*item.attendance, ids, assessment)) return false;
                }
                assessments.append(assessment);
            }
            for (const auto& scoreRow : sheet.scores) {
                const auto& [id, entries] = scoreRow;
                if (!ids.count(id) || entries.size() != sheet.assessments.size() || !Grading::hasScores(entries))
                    return Storage::fail("Invalid worksheet score record; save cancelled");
                QJsonArray points;
                for (size_t i = 0; i < entries.size(); ++i) {
                    if (entries[i] && (sheet.assessments[i].attendance
                                       || !Grading::validScore(*entries[i], sheet.assessments[i].total)))
                        return Storage::fail("Invalid worksheet score; save cancelled");
                    points.append(entries[i] ? QJsonValue(*entries[i]) : QJsonValue(QJsonValue::Null));
                }
                scores.append(QJsonObject{{"id", id}, {"points", points}});
            }
            const QJsonObject weights{{"quizzes", w.quizzes}, {"exams", w.exams}, {"performance", w.performance},
                                      {"attendance", w.attendance}, {"midterm", w.midterm}, {"finals", w.finals}};
            QJsonObject worksheet{{"year", year}, {"group", group}, {"semester", semester},
                {"code", QString::fromStdString(code)}, {"weights", weights}, {"assessments", assessments}, {"scores", scores}};
            if (!sheet.pendingAttendance.empty()) {
                QJsonArray pending;
                for (int id : sheet.pendingAttendance) {
                    if (!ids.count(id)) return Storage::fail("Invalid pending attendance record; save cancelled");
                    pending.append(id);
                }
                worksheet.insert("pendingAttendance", pending);
            }
            worksheets.append(worksheet);
        }
        return true;
    }

    static bool loadAcademicYears(const QJsonObject& row, Student& student) {
        if (!row.contains("academicYears")) return true;
        if (!row.value("academicYears").isArray()) return false;
        set<int> years;
        for (const auto& value : row.value("academicYears").toArray()) {
            if (!value.isObject()) return false;
            const auto record = value.toObject(); int year;
            if (!Storage::jsonInteger(record.value("year"), year) || year > 6 || !years.insert(year).second
                || !record.value("catalog").isArray() || !record.value("grades").isArray()) return false;
            AcademicYearRecord history; set<tuple<int, int, string>> subjects; set<pair<int, string>> courses;
            if (record.contains("program") || record.contains("section")) {
                if (!Storage::strings(record, {"program", "section"})) return false;
                const auto program = record.value("program").toString(), section = record.value("section").toString();
                if (!program.isEmpty() && classGroupCode(program, year, section).isEmpty()) return false;
                history.program = program.toStdString(); history.section = section.toStdString();
            }
            for (const auto& subjectValue : record.value("catalog").toArray()) {
                if (!subjectValue.isObject()) return false;
                const auto subject = subjectValue.toObject(); int units, semester, subjectYear;
                const string code = Storage::stringValue(subject, "code");
                if (!Storage::strings(subject, {"code"}) || !Storage::text(code)
                    || !Storage::jsonInteger(subject.value("units"), units)
                    || !Storage::integerField(subject, "semester", semester, 1, 1, 2)
                    || !Storage::integerField(subject, "year", subjectYear, 0, 0, 4)
                    || !subjects.insert({subjectYear, semester, code}).second) return false;
                history.catalog.push_back({code, units, semester, subjectYear});
            }
            for (const auto& gradeValue : record.value("grades").toArray()) {
                if (!gradeValue.isObject()) return false;
                const auto grade = gradeValue.toObject(); int semester; CourseGrade result;
                const string code = Storage::stringValue(grade, "code");
                if (!Storage::strings(grade, {"code"}) || !Storage::text(code)
                    || !Storage::integerField(grade, "semester", semester, 1, 1, 2)
                    || !courses.insert({semester, code}).second || !readCourseGrade(grade, result)) return false;
                history.grades[{semester, code}] = result;
            }
            student.setAcademicYearRecord(year, history);
        }
        return true;
    }
    static bool saveAcademicYears(const Student& student, QJsonArray& years) {
        for (const auto& entry : student.getAcademicYears()) {
            if (entry.first < 1 || entry.first > 6) return Storage::fail("Invalid academic year; save cancelled");
            QJsonArray catalog, grades; set<tuple<int, int, string>> codes;
            for (const auto& subject : entry.second.catalog) {
                if (subject.year < 0 || subject.year > 4 || subject.semester < 1 || subject.semester > 2 || !Storage::text(subject.code) || subject.units <= 0
                    || !codes.insert({subject.year, subject.semester, subject.code}).second)
                    return Storage::fail("Invalid academic year curriculum; save cancelled");
                catalog.append(QJsonObject{{"year", subject.year}, {"semester", subject.semester}, {"code", QString::fromStdString(subject.code)}, {"units", subject.units}});
            }
            for (const auto& course : entry.second.grades) {
                if (course.first.first < 1 || course.first.first > 2 || !Storage::text(course.first.second)
                    || !validCourseGrade(course.second))
                    return Storage::fail("Invalid academic year grade; save cancelled");
                grades.append(writeCourseGrade(course.first, course.second));
            }
            years.append(QJsonObject{{"year", entry.first}, {"catalog", catalog}, {"grades", grades},
                {"program", QString::fromStdString(entry.second.program)}, {"section", QString::fromStdString(entry.second.section)}});
        }
        return true;
    }

    static bool loadStudents(const string& filename, vector<Student>& list, Grading::Worksheets& sheets, bool allowMissing = false) {
        QByteArray data; if (!Storage::read(filename, data, &list, allowMissing)) return false;
        vector<Student> loaded; set<int> ids;
        auto bad = [&](const QString& detail) { return Storage::invalid(filename, &list, detail); };
        QJsonArray rows; QJsonObject root;
        if (Storage::isJson(data)) {
            if (!Storage::records(data, "students", rows, &root, STUDENT_DATA_VERSION)
                || (root.value("version").toInt() >= WORKSHEET_DATA_VERSION && !root.contains("worksheets")))
                return bad("Invalid student document/version");
            for (const auto& value : rows) {
                if (!value.isObject()) return bad("Student record must be an object");
                auto row = value.toObject(); int id;
                if (!Storage::jsonInteger(row.value("id"), id) || id > MAX_STUDENT_ID || !ids.insert(id).second
                    || !Storage::strings(row, {"name", "password", "question", "answer"})
                    || !row.value("firstLogin").isBool() || !row.value("recoveryConfigured").isBool()
                    || !row.value("grades").isArray() || !row.value("gwa").isDouble() || !Storage::grade(row.value("gwa").toDouble()))
                    return bad("Invalid or duplicate student record");
                string name = Storage::stringValue(row, "name"), pass = Storage::stringValue(row, "password");
                string question = Storage::stringValue(row, "question"), answer = Storage::stringValue(row, "answer");
                bool first = row.value("firstLogin").toBool(), ready = row.value("recoveryConfigured").toBool();
                if (!Storage::text(name) || !Security::isHash(pass) || (!answer.empty() && !Security::isHash(answer))
                    || (ready && (first || !Storage::text(question) || !Security::isHash(answer)))) return bad("Invalid student credentials");
                Student student(id, name, row.value("gwa").toDouble(), pass, first, question, answer, true, ready);
                int year;
                if (!Storage::integerField(row, "year", year, 0, 0, 6)
                    || (row.contains("section") && !row.value("section").isString())) return bad("Invalid student year or section");
                const string savedSection = Storage::stringValue(row, "section");
                student.setYearSection(year, savedSection);
                if (row.contains("program") && !row.value("program").isString()) return bad("Invalid student program");
                QString program = row.value("program").toString();
                QString section = QString::fromStdString(savedSection);
                if (program.trimmed().isEmpty()) {
                    static const QRegularExpression legacy("^([A-Za-z][A-Za-z0-9]*)-([1-6])-?([A-Za-z0-9]+)$");
                    auto match = legacy.match(section);
                    if (match.hasMatch()) {
                        program = match.captured(1); section = match.captured(3);
                        if (!year) year = match.captured(2).toInt();
                    }
                }
                if (!program.trimmed().isEmpty()) {
                    if (classGroupCode(program, year, section).isEmpty()) return bad("Invalid student class group");
                    student.setClassGroup(year, program.toStdString(), section.toStdString());
                }
                set<pair<int, string>> codes;
                for (auto grade : row.value("grades").toArray()) {
                    if (!grade.isObject()) return bad("Invalid course for student " + QString::number(id));
                    auto course = grade.toObject(); string code = Storage::stringValue(course, "code"); int semester; CourseGrade result;
                    if (!Storage::integerField(course, "semester", semester, 1, 1, 2)
                        || !Storage::strings(course, {"code"}) || !Storage::text(code) || !codes.insert({semester, code}).second
                        || !readCourseGrade(course, result))
                        return bad("Invalid course for student " + QString::number(id));
                    student.setCourseGrade(code, result, semester);
                }
                if (!loadAcademicYears(row, student)) return bad("Invalid academic year history for student " + QString::number(id));
                loaded.push_back(student);
            }
        } else {
            int lineNumber = 0;
            for (auto raw : data.split('\n')) {
                ++lineNumber; if (raw.endsWith('\r')) raw.chop(1); if (raw.trimmed().isEmpty()) continue;
                auto fields = Storage::split(raw.toStdString(), '|'); int id; double gwa;
                auto invalidLine = [&] { return bad("Invalid student line " + QString::number(lineNumber)); };
                if (fields.size() < 3 || !Storage::integer(fields[0], id, MAX_STUDENT_ID) || !ids.insert(id).second
                    || !Storage::text(fields[1]) || !Storage::number(fields[2], gwa)) return invalidLine();
                bool accountFormat = fields.size() >= 7 && (fields[4] == "0" || fields[4] == "1");
                string pass = "temp" + to_string(id), question, answer;
                bool first = true, ready = false; size_t start = 3;
                if (accountFormat) {
                    pass = fields[3]; first = fields[4] == "1"; question = fields[5]; answer = fields[6]; start = 7;
                    if (pass.empty()) return invalidLine();
                    first = first || !Security::validPasswordLength(QString::fromStdString(pass));
                    ready = !first && Storage::text(question) && Storage::text(answer) && answer != "Default";
                    if (!ready) first = true;
                }
                map<string, CourseGrade> grades;
                for (size_t i = start; i < fields.size(); ++i) {
                    auto course = Storage::split(fields[i], ','); double mid, final;
                    if ((course.size() != 2 && course.size() != 3) || !Storage::text(course[0])
                        || grades.count(course[0]) || !Storage::number(course[1], mid)) return invalidLine();
                    final = mid;
                    if (course.size() == 3 && !Storage::number(course[2], final)) return invalidLine();
                    grades[course[0]] = {mid, final};
                }
                Student student(id, fields[1], gwa, pass, first, question, answer, false, ready);
                for (const auto& course : grades) student.setCourseGrade(course.first, course.second);
                loaded.push_back(student);
            }
        }
        Grading::Worksheets loadedSheets;
        if (!loadWorksheets(root, ids, loadedSheets)) return bad("Invalid grading worksheets");
        list = std::move(loaded); sheets = std::move(loadedSheets); return true;
    }

    static bool saveStudents(const string& filename, const vector<Student>& list, const Grading::Worksheets& sheets) {
        QJsonArray rows; set<int> ids;
        for (const auto& student : list) {
            if (student.getId() <= 0 || student.getId() > MAX_STUDENT_ID || !ids.insert(student.getId()).second || !Storage::text(student.getName())
                || student.getYear() < 0 || student.getYear() > 6
                || (!student.getProgram().empty() && student.getClassGroup().isEmpty())
                || !Security::isHash(student.getPassword()) || (!student.getSecAnswer().empty() && !Security::isHash(student.getSecAnswer())) || !Storage::grade(student.getGwa())) return Storage::fail("Invalid student; save cancelled");
            QJsonArray grades;
            for (const auto& course : student.getGrades()) {
                if (course.first.first < 1 || course.first.first > 2 || !Storage::text(course.first.second)
                    || !validCourseGrade(course.second))
                    return Storage::fail("Invalid course grade; save cancelled");
                grades.append(writeCourseGrade(course.first, course.second));
            }
            QJsonArray academicYears;
            if (!saveAcademicYears(student, academicYears)) return false;
            rows.append(QJsonObject{{"id", student.getId()}, {"name", QString::fromStdString(student.getName())},
                {"program", QString::fromStdString(student.getProgram())}, {"year", student.getYear()}, {"section", QString::fromStdString(student.getSection())}, {"gwa", student.getGwa()},
                {"password", QString::fromStdString(student.getPassword())}, {"firstLogin", student.isFirstLogin()},
                {"recoveryConfigured", student.hasRecovery()}, {"question", QString::fromStdString(student.getSecQuestion())},
                {"answer", QString::fromStdString(student.getSecAnswer())}, {"grades", grades}, {"academicYears", academicYears}});
        }
        QJsonArray worksheets;
        if (!saveWorksheets(sheets, ids, worksheets)) return false;
        const QJsonObject root{{"version", STUDENT_DATA_VERSION}, {"kind", "students"}, {"records", rows}, {"worksheets", worksheets}};
        return Storage::write(filename, QJsonDocument(root).toJson(), &list);
    }

    static bool loadClassGroups(const string& filename, vector<ClassGroup>& groups) {
        QByteArray bytes; if (!Storage::read(filename, bytes, &groups, true)) return false;
        if (bytes.isEmpty()) { groups.clear(); return true; }
        QJsonArray rows;
        if (!Storage::records(bytes, "class-groups", rows)) return Storage::invalid(filename, &groups, "Invalid class group data");
        vector<ClassGroup> loaded; set<QString> codes;
        for (const auto& value : rows) {
            if (!value.isObject()) return Storage::invalid(filename, &groups, "Invalid class group");
            const auto row = value.toObject(); int year;
            if (!Storage::strings(row, {"program", "section"}) || !Storage::integerField(row, "year", year, 0, 1, 6))
                return Storage::invalid(filename, &groups, "Invalid class group fields");
            ClassGroup group{normalizeProgram(row["program"].toString()).toStdString(), year, normalizeSection(row["section"].toString()).toStdString()};
            if (group.code().isEmpty() || !codes.insert(group.code()).second) return Storage::invalid(filename, &groups, "Invalid or duplicate class group");
            loaded.push_back(group);
        }
        groups = std::move(loaded); return true;
    }
    static bool saveClassGroups(const string& filename, const vector<ClassGroup>& groups) {
        QJsonArray rows; set<QString> codes;
        for (const auto& group : groups) {
            if (group.code().isEmpty() || !codes.insert(group.code()).second) return Storage::fail("Invalid or duplicate class group");
            rows.append(QJsonObject{{"program", QString::fromStdString(group.program)}, {"year", group.year}, {"section", QString::fromStdString(group.section)}});
        }
        return Storage::write(filename, Storage::document("class-groups", rows), &groups);
    }

    static bool loadProfessors(const string& filename, map<string, ProfAccount>& profs, bool allowMissing = false) {
        QByteArray data; if (!Storage::read(filename, data, &profs, allowMissing)) return false;
        map<string, ProfAccount> loaded; QJsonArray rows;
        auto bad = [&](const QString& detail) { return Storage::invalid(filename, &profs, detail); };
        if (Storage::isJson(data)) {
            if (!Storage::records(data, "professors", rows)) return bad("Invalid professor document/version");
            for (const auto& value : rows) {
                if (!value.isObject()) return bad("Invalid professor record");
                auto row = value.toObject();
                if (!Storage::strings(row, {"username", "password", "question", "answer"})
                    || !row.value("firstLogin").isBool() || !row.value("recoveryConfigured").isBool()) return bad("Incomplete professor record");
                string user = Storage::stringValue(row, "username"), pass = Storage::stringValue(row, "password");
                string question = Storage::stringValue(row, "question"), answer = Storage::stringValue(row, "answer");
                bool first = row.value("firstLogin").toBool(), ready = row.value("recoveryConfigured").toBool();
                if (!Storage::text(user) || user == "Head" || loaded.count(user) || !Security::isHash(pass)
                    || (!answer.empty() && !Security::isHash(answer)) || (ready && (first || !Storage::text(question) || !Security::isHash(answer))))
                    return bad("Invalid or duplicate professor credentials");
                loaded.emplace(user, ProfAccount(pass, first, question, answer, true, ready));
            }
        } else {
            int lineNumber = 0;
            for (auto raw : data.split('\n')) {
                ++lineNumber; if (raw.endsWith('\r')) raw.chop(1); if (raw.trimmed().isEmpty()) continue;
                auto fields = Storage::split(raw.toStdString(), '|');
                if ((fields.size() != 2 && fields.size() != 5) || !Storage::text(fields[0]) || fields[0] == "Head"
                    || fields[1].empty() || loaded.count(fields[0]) || (fields.size() == 5 && fields[2] != "0" && fields[2] != "1"))
                    return bad("Invalid professor line " + QString::number(lineNumber));
                bool first = fields.size() == 2 || fields[2] == "1";
                string question = fields.size() == 5 ? fields[3] : "", answer = fields.size() == 5 ? fields[4] : "";
                first = first || !Security::validPasswordLength(QString::fromStdString(fields[1]));
                bool ready = !first && Storage::text(question) && Storage::text(answer) && answer != "Computer Science";
                loaded.emplace(fields[0], ProfAccount(fields[1], !ready, question, answer, false, ready));
            }
        }
        profs = std::move(loaded); return true;
    }

    static bool saveProfessors(const string& filename, const map<string, ProfAccount>& profs) {
        QJsonArray rows;
        for (const auto& entry : profs) {
            const auto& account = entry.second;
            if (!Storage::text(entry.first) || entry.first == "Head" || !Security::isHash(account.password)
                || (!account.secAnswer.empty() && !Security::isHash(account.secAnswer))) return Storage::fail("Invalid professor; save cancelled");
            rows.append(QJsonObject{{"username", QString::fromStdString(entry.first)}, {"password", QString::fromStdString(account.password)},
                {"firstLogin", account.firstLogin}, {"recoveryConfigured", account.hasRecovery()},
                {"question", QString::fromStdString(account.secQuestion)}, {"answer", QString::fromStdString(account.secAnswer)}});
        }
        return Storage::write(filename, Storage::document("professors", rows), &profs);
    }

    static bool loadHead(const string& filename, HeadAccount& account, bool allowMissing = false) {
        QByteArray data; if (!Storage::read(filename, data, &account, allowMissing)) return false;
        if (data.isEmpty() && allowMissing && !QFileInfo::exists(Storage::path(filename))) { account = HeadAccount(); return true; }
        auto bad = [&] { return Storage::invalid(filename, &account, "Invalid head account"); };
        HeadAccount loaded; QJsonArray rows;
        if (Storage::isJson(data)) {
            if (!Storage::records(data, "head", rows) || rows.size() != 1 || !rows[0].isObject()) return bad();
            auto row = rows[0].toObject();
            if (!Storage::strings(row, {"password", "question", "answer"})
                || !row.value("firstLogin").isBool() || !row.value("recoveryConfigured").isBool()) return bad();
            loaded = {Storage::stringValue(row, "password"), Storage::stringValue(row, "question"), Storage::stringValue(row, "answer"),
                row.value("firstLogin").toBool(), row.value("recoveryConfigured").toBool()};
            if (!Security::isHash(loaded.password) || (!loaded.answer.empty() && !Security::isHash(loaded.answer))
                || (loaded.recoveryConfigured && (loaded.firstLogin || !Storage::text(loaded.question) || !Security::isHash(loaded.answer)))) return bad();
        } else {
            QByteArray line = data.trimmed(); if (line.contains('\n') || line.contains('\r')) return bad();
            auto fields = Storage::split(line.toStdString(), '|');
            if (fields.size() != 3 || fields[0].empty() || !Storage::text(fields[1]) || !Storage::text(fields[2])) return bad();
            bool first = fields[0] == "schoolhead" || fields[2] == "schoolhead" || fields[2] == "Default" || !Security::validPasswordLength(QString::fromStdString(fields[0]));
            loaded = {Security::hash(fields[0]), fields[1], Security::hash(Security::answerText(fields[2])), first, !first};
        }
        account = loaded; return true;
    }
    static bool saveHead(const string& filename, const HeadAccount& account) {
        if (!Security::isHash(account.password) || (!account.answer.empty() && !Security::isHash(account.answer))
            || (account.recoveryConfigured && (account.firstLogin || !Storage::text(account.question) || !Security::isHash(account.answer))))
            return Storage::fail("Invalid head credentials; save cancelled");
        QJsonArray rows{QJsonObject{{"password", QString::fromStdString(account.password)}, {"question", QString::fromStdString(account.question)},
            {"answer", QString::fromStdString(account.answer)}, {"firstLogin", account.firstLogin}, {"recoveryConfigured", account.recoveryConfigured}}};
        return Storage::write(filename, Storage::document("head", rows), &account);
    }

    static bool loadCatalog(const string& filename, vector<MasterSubject>& catalog, bool allowMissing = false) {
        QByteArray data; if (!Storage::read(filename, data, &catalog, allowMissing)) return false;
        vector<MasterSubject> loaded; set<tuple<int, int, string>> codes; QJsonArray rows;
        auto bad = [&] { return Storage::invalid(filename, &catalog, "Invalid or duplicate curriculum subject"); };
        if (Storage::isJson(data)) {
            if (!Storage::records(data, "curriculum", rows)) return bad();
            for (auto value : rows) {
                if (!value.isObject()) return bad();
                auto row = value.toObject(); int units, semester, year; string code = Storage::stringValue(row, "code");
                if (!Storage::integerField(row, "year", year, 0, 0, 4)
                    || !Storage::integerField(row, "semester", semester, 1, 1, 2)
                    || !Storage::strings(row, {"code"}) || !Storage::text(code) || !codes.insert({year, semester, code}).second
                    || !Storage::jsonInteger(row.value("units"), units)) return bad();
                loaded.push_back({code, units, semester, year});
            }
        } else {
            for (auto raw : data.split('\n')) {
                if (raw.endsWith('\r')) raw.chop(1); if (raw.trimmed().isEmpty()) continue;
                auto fields = Storage::split(raw.toStdString(), '|'); int units;
                if (fields.size() != 2 || !Storage::text(fields[0]) || !codes.insert({0, 1, fields[0]}).second || !Storage::integer(fields[1], units)) return bad();
                loaded.push_back({fields[0], units});
            }
        }
        catalog = std::move(loaded); return true;
    }
    static bool saveCatalog(const string& filename, const vector<MasterSubject>& catalog) {
        QJsonArray rows; set<tuple<int, int, string>> codes;
        for (const auto& subject : catalog) {
            if (subject.year < 0 || subject.year > 4 || subject.semester < 1 || subject.semester > 2 || !Storage::text(subject.code) || subject.units <= 0
                || !codes.insert({subject.year, subject.semester, subject.code}).second) return Storage::fail("Invalid curriculum; save cancelled");
            rows.append(QJsonObject{{"year", subject.year}, {"semester", subject.semester}, {"code", QString::fromStdString(subject.code)}, {"units", subject.units}});
        }
        return Storage::write(filename, Storage::document("curriculum", rows), &catalog);
    }

    static bool loadTasks(const string& filename, vector<TodoItem>& tasks) {
        QByteArray data; if (!Storage::read(filename, data, &tasks, true)) return false;
        vector<TodoItem> loaded; QJsonArray rows;
        auto bad = [&] { return Storage::invalid(filename, &tasks, "Invalid task record"); };
        if (Storage::isJson(data)) {
            if (!Storage::records(data, "tasks", rows, nullptr, TASK_DATA_VERSION)) return bad();
            for (auto value : rows) {
                if (!value.isObject()) return bad();
                auto row = value.toObject();
                if (!Storage::strings(row, {"task", "priority"}) || !Storage::text(Storage::stringValue(row, "task"))) return bad();
                if ((row.contains("course") && !row.value("course").isString())
                    || (row.contains("dueDate") && !row.value("dueDate").isString())
                    || (row.contains("dueTime") && !row.value("dueTime").isString())) return bad();
                string course = Storage::stringValue(row, "course"); int semester;
                if (!Storage::integerField(row, "semester", semester, course.empty() ? 0 : 1, 0, 2)
                    || (course.empty() ? semester != 0 : semester == 0 || !Storage::text(course))) return bad();
                const QString dateText = row.value("dueDate").toString();
                const QDate dueDate = QDate::fromString(dateText, Qt::ISODate);
                if (!dateText.isEmpty() && (!dueDate.isValid() || dueDate.toString(Qt::ISODate) != dateText)) return bad();
                const QString timeText = row.value("dueTime").toString();
                const QTime dueTime = QTime::fromString(timeText, Qt::ISODate);
                if (!timeText.isEmpty() && (!dueDate.isValid() || !dueTime.isValid() || dueTime.toString(Qt::ISODate) != timeText)) return bad();
                loaded.push_back({Storage::stringValue(row, "task"), Storage::stringValue(row, "priority"), course, dueDate, semester, dueTime});
            }
        } else {
            for (auto raw : data.split('\n')) {
                if (raw.endsWith('\r')) raw.chop(1); if (raw.trimmed().isEmpty()) continue;
                int pipe = raw.indexOf('|');
                loaded.push_back({(pipe < 0 ? raw : raw.mid(pipe+1)).toStdString(),
                    pipe < 0 ? "🟡 Medium" : raw.left(pipe).toStdString(), {}, {}, 0, {}});
            }
        }
        tasks = std::move(loaded); return true;
    }
    static bool saveTasks(const string& filename, const vector<TodoItem>& tasks) {
        QJsonArray rows;
        for (const auto& task : tasks) {
            if (!Storage::text(task.task) || (task.course.empty() ? task.semester != 0
                : task.semester < 1 || task.semester > 2 || !Storage::text(task.course))
                || (task.dueTime.isValid() && !task.dueDate.isValid())) return Storage::fail("Invalid reminder; save cancelled");
            rows.append(QJsonObject{{"task", QString::fromStdString(task.task)}, {"priority", QString::fromStdString(task.priority)},
                {"course", QString::fromStdString(task.course)}, {"semester", task.semester}, {"dueDate", task.dueDate.toString(Qt::ISODate)},
                {"dueTime", task.dueTime.toString(Qt::ISODate)}});
        }
        return Storage::write(filename, QJsonDocument(QJsonObject{{"version", TASK_DATA_VERSION}, {"kind", "tasks"}, {"records", rows}}).toJson(), &tasks);
    }
};

string Storage::taskFilename(UserRole role, int id, const string& username) {
    if (role == ROLE_HEAD) return "todo_head.txt";
    if (role == ROLE_STUDENT) return "todo_" + to_string(id) + ".txt";
    const QString name = QString::fromStdString(username);
    bool safe = !name.isEmpty();
    for (QChar c : name) if (c.unicode() < 32 || QString("<>:\"/\\|?*").contains(c)) safe = false;
    string oldName = "todo_" + username + ".txt";
    bool digitsOnly = true;
    for (char c : username) if (c < '0' || c > '9') digitsOnly = false;
    safe = safe && name.compare("head", Qt::CaseInsensitive) != 0 && !digitsOnly && !name.startsWith("prof_", Qt::CaseInsensitive);
    if (safe && QDir::current().entryList(QDir::Files).contains(QString::fromStdString(oldName))) return oldName;
    return "todo_prof_" + QCryptographicHash::hash(QByteArray::fromStdString(username), QCryptographicHash::Sha256).toHex().toStdString() + ".txt";
}

namespace RecoveryLimit {
    bool attempt(const string& account, bool correct) {
        QLockFile lock(Storage::path("recovery_limits.json") + ".attempt.lock");
        if (!lock.tryLock(0)) return Storage::fail("Recovery is busy. Try again shortly.");
        QByteArray data; int owner = 0;
        if (!Storage::read("recovery_limits.json", data, &owner, true)) return false;
        QJsonObject limits;
        if (!data.isEmpty()) {
            QJsonParseError error; auto document = QJsonDocument::fromJson(data, &error);
            if (error.error != QJsonParseError::NoError || !document.isObject()) return Storage::fail("Recovery attempt file is damaged. Contact the administrator.");
            limits = document.object();
        }
        QString key = QString::fromLatin1(QCryptographicHash::hash(QByteArray::fromStdString(account), QCryptographicHash::Sha256).toHex());
        if (limits.contains(key) && !limits.value(key).isObject()) return Storage::fail("Invalid recovery attempt record.");
        QJsonObject record = limits.value(key).toObject();
        qint64 now = QDateTime::currentSecsSinceEpoch();
        double until = record.value("until").toDouble(); int failures = record.value("failures").toInt();
        if (!record.isEmpty() && (!record.value("until").isDouble() || !record.value("failures").isDouble()
            || !isfinite(until) || until < 0 || floor(until) != until || failures < 0 || failures > 5 || record.value("failures").toDouble() != failures)) return Storage::fail("Invalid recovery attempt record.");
        if (until > now) return Storage::fail("Too many incorrect answers. Try again in five minutes.");
        if (until > 0) failures = 0;
        if (correct) limits.remove(key);
        else { ++failures; limits[key] = QJsonObject{{"failures", failures}, {"until", failures >= 5 ? double(now + 300) : 0.0}}; }
        bool saved = Storage::write("recovery_limits.json", QJsonDocument(limits).toJson(), &owner);
        Storage::revisions.erase({Storage::path("recovery_limits.json"), &owner}); return saved;
    }
}

class SetupSecurityDialog : public QDialog {
private:
    QLineEdit *newPassInput, *confirmPassInput, *customQuestionInput, *answerInput;
    QComboBox *questionCombo;

public:
    SetupSecurityDialog(QWidget* parent = nullptr, const QString& titleStr = "Mandatory Security Setup") : QDialog(parent) {
        setWindowTitle(titleStr);
        setMinimumWidth(520);

        QVBoxLayout* layout = new QVBoxLayout(this);
        const bool changingPassword = titleStr.startsWith("Change", Qt::CaseInsensitive);
        const bool creatingAccount = titleStr.startsWith("Create", Qt::CaseInsensitive);
        const QString help = changingPassword
            ? "Update your password and recovery information.\nChoose Cancel to keep your current settings."
            : creatingAccount ? "Create your administrator password and recovery question."
            : "Complete account setup with a new password and recovery question.";
        QLabel* infoLabel = new QLabel(help + "\n" + Security::PasswordRequirements, this);
        infoLabel->setAlignment(Qt::AlignCenter); infoLabel->setWordWrap(true);
        layout->addWidget(infoLabel);

        QFormLayout* formLayout = new QFormLayout();
        newPassInput = makePasswordInput(this);
        confirmPassInput = makePasswordInput(this);

        questionCombo = new QComboBox(this);
        questionCombo->addItems({"What is the name of your first school?", "What is your mother's maiden name?",
                                 "What is your favorite childhood pet's name?", "What city were you born in?", "Write custom question..."});

        customQuestionInput = new QLineEdit(this); customQuestionInput->setPlaceholderText("Type custom question here"); customQuestionInput->hide();
        answerInput = makeSecretInput(this); answerInput->setPlaceholderText("Security Answer (case-insensitive)");

        formLayout->addRow("New Password:", newPassInput);
        formLayout->addRow("Confirm Password:", confirmPassInput);
        formLayout->addRow("Security Question:", questionCombo);
        formLayout->addRow("", customQuestionInput);
        formLayout->addRow("Security Answer:", answerInput);
        layout->addLayout(formLayout);

        auto* saveBtn = addDialogButtons(this, layout, changingPassword ? "Save Changes" : creatingAccount ? "Create Account" : "Save & Complete Setup");

        connect(questionCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int idx){
            customQuestionInput->setVisible(idx == 4);
        });
        connect(saveBtn, &QPushButton::clicked, this, &SetupSecurityDialog::handleSave);
    }

    string getPassword() const { return newPassInput->text().toStdString(); }
    string getQuestion() const { return (questionCombo->currentIndex() == 4) ? customQuestionInput->text().trimmed().toStdString() : questionCombo->currentText().toStdString(); }
    string getAnswer() const { return answerInput->text().trimmed().toStdString(); }

private:
    void handleSave() {
        if (!Security::validPassword(newPassInput->text())) { QMessageBox::warning(this, "Weak Password", Security::PasswordRequirements); return; }
        if (newPassInput->text() != confirmPassInput->text()) { QMessageBox::warning(this, "Mismatch", "Passwords do not match!"); return; }
        if (getQuestion().empty() || getAnswer().empty()) { QMessageBox::warning(this, "Input Required", "Please complete all security fields."); return; }
        StartupTrace::note("Setup: input validated; accepting form.");
        accept();
    }
};

class ForgotPasswordDialog : public QDialog {
private:
    QComboBox* roleCombo;
    QLineEdit *idOrUserInput, *answerInput, *newPassInput, *confirmPassInput;
    QLabel* questionDisplay;
    QPushButton* resetPassBtn;

    vector<Student>& roster;
    map<string, ProfAccount>& profAccounts;
    HeadAccount& headAccount;
    string targetAnswer, targetProfUser;
    function<void()> undoPassword;
    int targetStudentId = -1, targetRole = -1;
    string targetInput;

public:
    ForgotPasswordDialog(vector<Student>& st, map<string, ProfAccount>& profs, HeadAccount& head, QWidget* parent = nullptr)
        : QDialog(parent), roster(st), profAccounts(profs), headAccount(head) {

        setWindowTitle("Password Recovery");
        setMinimumWidth(540);

        QVBoxLayout* layout = new QVBoxLayout(this);
        QLabel* header = new QLabel("Reset Forgotten Password", this);
        header->setStyleSheet("font-size: 22px; font-weight: bold; color: #00d2ff;");
        header->setAlignment(Qt::AlignCenter);
        layout->addWidget(header);

        QFormLayout* form = new QFormLayout();
        roleCombo = new QComboBox(this); roleCombo->addItems({"Student", "Professor", "Head Admin"});
        idOrUserInput = new QLineEdit(this); idOrUserInput->setPlaceholderText("Enter Student ID or Username");

        auto* fetchQuestionBtn = makeButton("Fetch Security Question", this, "#2e86de", "#fff", 6);
        questionDisplay = new QLabel("Click 'Fetch Security Question' above.", this);
        questionDisplay->setTextFormat(Qt::PlainText); questionDisplay->setWordWrap(true); questionDisplay->setStyleSheet("color: #70a1ff; font-weight: bold; margin-top: 5px;");

        answerInput = makeSecretInput(this); answerInput->setPlaceholderText("Security Answer");
        newPassInput = makePasswordInput(this);
        confirmPassInput = makePasswordInput(this);

        form->addRow("Account Role:", roleCombo);
        form->addRow("ID / Username:", idOrUserInput);
        form->addRow("", fetchQuestionBtn);
        form->addRow("Security Question:", questionDisplay);
        form->addRow("Your Answer:", answerInput);
        form->addRow("New Password:", newPassInput);
        form->addRow("Confirm Password:", confirmPassInput);
        layout->addLayout(form);
        addPasswordRequirements(layout, this);

        QHBoxLayout* btnLayout = new QHBoxLayout();
        auto* backToLoginBtn = makeButton("Back to Login", this, "#33334d", "#fff", 10);
        resetPassBtn = makeButton("Reset Password Now", this, "#00d2ff", "#000", 10);
        btnLayout->addWidget(backToLoginBtn);
        btnLayout->addWidget(resetPassBtn);
        layout->addLayout(btnLayout);

        resetPassBtn->setEnabled(false);
        connect(roleCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) { invalidateTarget(); });
        connect(idOrUserInput, &QLineEdit::textChanged, this, [this](const QString&) { invalidateTarget(); });
        connect(fetchQuestionBtn, &QPushButton::clicked, this, &ForgotPasswordDialog::handleFetchQuestion);
        connect(resetPassBtn, &QPushButton::clicked, this, &ForgotPasswordDialog::handleResetPassword);
        connect(backToLoginBtn, &QPushButton::clicked, this, &QDialog::reject);
    }

    int recoveredRole() const { return targetRole; }
    void restoreAccount() { if (undoPassword) undoPassword(); }

private:
    void handleFetchQuestion() {
        invalidateTarget();
        string input = idOrUserInput->text().trimmed().toStdString();
        int role = roleCombo->currentIndex();
        string question;
        if (role == 0) {
            int id;
            if (!Storage::integer(input, id, MAX_STUDENT_ID)) { QMessageBox::warning(this, "Invalid ID", "Enter a positive Student ID of up to 9 digits."); return; }
            auto found = find_if(roster.begin(), roster.end(), [id](const Student& student) { return student.getId() == id; });
            if (found == roster.end() || !found->hasRecovery()) { unavailable(); return; }
            targetStudentId = id; question = found->getSecQuestion(); targetAnswer = found->getSecAnswer();
        } else if (role == 1) {
            auto found = profAccounts.find(input);
            if (found == profAccounts.end() || !found->second.hasRecovery()) { unavailable(); return; }
            targetProfUser = input; question = found->second.secQuestion; targetAnswer = found->second.secAnswer;
        } else if (role == 2 && input == "Head" && headAccount.recoveryConfigured && !headAccount.firstLogin) {
            question = headAccount.question; targetAnswer = headAccount.answer;
        } else { unavailable(); return; }
        targetInput = input; targetRole = role;
        questionDisplay->setText(QString::fromStdString(question));
        resetPassBtn->setEnabled(true);
    }

    void invalidateTarget() {
        targetRole = -1; targetStudentId = -1;
        targetInput.clear(); targetProfUser.clear(); targetAnswer.clear(); undoPassword = {};
        questionDisplay->setText("Fetch the question for this account."); resetPassBtn->setEnabled(false);
    }
    void unavailable() {
        invalidateTarget();
        QMessageBox::warning(this, "Recovery Unavailable", "Account not found or security setup is incomplete. Contact your administrator.");
    }

    void handleResetPassword() {
        if (targetRole < 0 || targetRole != roleCombo->currentIndex() || targetInput != idOrUserInput->text().trimmed().toStdString()) {
            invalidateTarget(); QMessageBox::warning(this, "Step Required", "Fetch this account's security question first."); return;
        }
        Student* student = nullptr; ProfAccount* professor = nullptr;
        string currentAnswer;
        if (targetRole == 0) {
            auto found = find_if(roster.begin(), roster.end(), [this](const Student& row) { return row.getId() == targetStudentId; });
            if (found == roster.end() || !found->hasRecovery()) { unavailable(); return; }
            student = &*found; currentAnswer = student->getSecAnswer();
        } else if (targetRole == 1) {
            auto found = profAccounts.find(targetProfUser);
            if (found == profAccounts.end() || !found->second.hasRecovery()) { unavailable(); return; }
            professor = &found->second; currentAnswer = professor->secAnswer;
        } else {
            if (!headAccount.recoveryConfigured || headAccount.firstLogin) { unavailable(); return; }
            currentAnswer = headAccount.answer;
        }
        if (currentAnswer != targetAnswer) { unavailable(); return; }
        if (!Security::validPassword(newPassInput->text())) {
            QMessageBox::warning(this, "Weak Password", Security::PasswordRequirements); return;
        }
        if (newPassInput->text() != confirmPassInput->text()) {
            QMessageBox::warning(this, "Mismatch", "Passwords do not match!"); return;
        }
        bool correct = Security::verify(Security::answerText(answerInput->text().toStdString()), currentAnswer);
        if (!RecoveryLimit::attempt(to_string(targetRole) + ":" + (targetRole == 0 ? to_string(targetStudentId) : targetInput), correct)) { Storage::report(this); return; }
        if (!correct) { QMessageBox::critical(this, "Incorrect Answer", "The security answer is incorrect."); return; }
        string password = newPassInput->text().toStdString();
        if (student) {
            undoPassword = [this, id = targetStudentId, previous = *student] {
                auto found = find_if(roster.begin(), roster.end(), [id](const Student& row) { return row.getId() == id; });
                if (found != roster.end()) *found = previous;
            };
            student->setPassword(password);
        } else if (professor) {
            undoPassword = [this, user = targetProfUser, previous = *professor] { profAccounts.at(user) = previous; };
            professor->password = Security::hash(password);
        } else {
            undoPassword = [this, previous = headAccount] { headAccount = previous; };
            headAccount.password = Security::hash(password);
        }
        accept();
    }
};

class AddProfDialog : public QDialog {
private:
    QLineEdit *userInput, *passInput;

public:
    AddProfDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle("Add Professor Account"); setMinimumWidth(500);
        QVBoxLayout* layout = new QVBoxLayout(this);
        QFormLayout* form = new QFormLayout();

        userInput = new QLineEdit(this); userInput->setPlaceholderText("e.g. prof_smith");
        passInput = makePasswordInput(this);
        form->addRow("Username:", userInput); form->addRow("Password:", passInput);
        layout->addLayout(form);
        addPasswordRequirements(layout, this);

        auto* saveBtn = addDialogButtons(this, layout, "Create Account");

        connect(saveBtn, &QPushButton::clicked, this, [this] {
            if (userInput->text().trimmed().isEmpty()) { QMessageBox::warning(this, "Username Required", "Enter a username."); return; }
            if (!Security::validPassword(passInput->text())) { QMessageBox::warning(this, "Weak Password", Security::PasswordRequirements); return; }
            accept();
        });
    }

    string getUsername() const { return userInput->text().trimmed().toStdString(); }
    string getPassword() const { return passInput->text().toStdString(); }
};

class AccountPasswordDialog : public QDialog {
private:
    QLineEdit* newPassInput;

public:
    AccountPasswordDialog(const string& accName, const QString& action, QWidget* parent)
        : QDialog(parent) {
        setWindowTitle(action); setMinimumWidth(520);
        QVBoxLayout* layout = new QVBoxLayout(this);
        QLabel* info = new QLabel(QString("Account: <b>%1</b>").arg(QString::fromStdString(accName).toHtmlEscaped()), this);
        info->setAlignment(Qt::AlignCenter); layout->addWidget(info);

        QFormLayout* form = new QFormLayout();
        newPassInput = makePasswordInput(this);
        form->addRow("New Password:", newPassInput); layout->addLayout(form);
        addPasswordRequirements(layout, this);

        auto* saveBtn = addDialogButtons(this, layout, action);

        connect(saveBtn, &QPushButton::clicked, this, [this] {
            if (!Security::validPassword(newPassInput->text())) { QMessageBox::warning(this, "Weak Password", Security::PasswordRequirements); return; }
            accept();
        });
    }

    string getNewPassword() const { return newPassInput->text().toStdString(); }
};

class EditAnnouncementDialog : public QDialog {
private:
    QTextEdit* announcementInput;

public:
    EditAnnouncementDialog(const string& currentText, QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle("Post Class Announcement"); setMinimumSize(600, 380);
        QVBoxLayout* layout = new QVBoxLayout(this);
        QLabel* label = new QLabel("Post an announcement visible to all enrolled students:", this);
        label->setStyleSheet("font-weight: bold; color: #00d2ff;"); layout->addWidget(label);

        announcementInput = new QTextEdit(this); announcementInput->setPlainText(QString::fromStdString(currentText));
        layout->addWidget(announcementInput);

        auto* saveBtn = addDialogButtons(this, layout, "Post Announcement");

        connect(saveBtn, &QPushButton::clicked, this, &QDialog::accept);
    }

    string getAnnouncement() const { return announcementInput->toPlainText().trimmed().toStdString(); }
};

class LoginDialog : public QDialog {
private:
    vector<Student>& roster;
    const Grading::Worksheets& worksheets;
    map<string, ProfAccount> profAccounts;
    HeadAccount headAccount;
    const string profFilename = "professors.txt", headFilename = "head_admin.txt";

    QStackedWidget* formStack;
    QLineEdit *studentIdInput, *studentPassInput, *profUser, *profPass;
    QLabel* modeTitle;
    QPushButton *toggleModeBtn, *forgotPassBtn;

    UserRole loggedRole;
    int loggedStudentId = -1;
    string loggedProfUser;
    bool authInProgress = false;

public:
    LoginDialog(vector<Student>& stList, const Grading::Worksheets& grades, QWidget* parent = nullptr)
        : QDialog(parent), roster(stList), worksheets(grades) {
        if (!FileIO::loadHead(headFilename, headAccount) || !FileIO::loadProfessors(profFilename, profAccounts)) throw runtime_error(Storage::lastError.toStdString());
        setWindowTitle("System Login"); setMinimumSize(540, 480);

        QVBoxLayout* mainLayout = new QVBoxLayout(this); mainLayout->setContentsMargins(25, 25, 25, 25);
        modeTitle = new QLabel("Student Portal Access", this);
        modeTitle->setStyleSheet("font-size: 26px; font-weight: bold; color: #00d2ff;"); modeTitle->setAlignment(Qt::AlignCenter);
        mainLayout->addWidget(modeTitle);

        formStack = new QStackedWidget(this);

        QWidget* studentPage = new QWidget(this); QVBoxLayout* stLayout = new QVBoxLayout(studentPage);
        QFormLayout* stForm = new QFormLayout();
        studentIdInput = new QLineEdit(this); studentIdInput->setPlaceholderText("Enter Student ID (e.g. 1001)"); studentIdInput->setValidator(new QIntValidator(1, MAX_STUDENT_ID, this)); studentIdInput->setMaxLength(9);
        studentPassInput = makePasswordInput(this);
        stForm->addRow("Student ID:", studentIdInput); stForm->addRow("Password:", studentPassInput);
        stLayout->addLayout(stForm);
        auto* studentLoginBtn = makeButton("Login as Student", this, "#00d2ff", "#000", 10);
        stLayout->addWidget(studentLoginBtn); formStack->addWidget(studentPage);

        QWidget* profPage = new QWidget(this); QVBoxLayout* prLayout = new QVBoxLayout(profPage);
        QFormLayout* prForm = new QFormLayout();
        profUser = new QLineEdit(this); profUser->setPlaceholderText("Username (Head or prof_user)");
        profPass = makePasswordInput(this);
        prForm->addRow("Username:", profUser); prForm->addRow("Password:", profPass);
        prLayout->addLayout(prForm);
        auto* profLoginBtn = makeButton("Login as Staff / Admin", this, "#2e86de", "#fff", 10);
        prLayout->addWidget(profLoginBtn); formStack->addWidget(profPage);

        mainLayout->addWidget(formStack);

        toggleModeBtn = new QPushButton("Are you Staff / Head? Click to Login", this);
        toggleModeBtn->setStyleSheet("background: transparent; color: #a55eea; text-decoration: underline; border: none; font-weight: bold;");
        mainLayout->addWidget(toggleModeBtn);

        forgotPassBtn = new QPushButton("Forgot Password?", this);
        forgotPassBtn->setStyleSheet("background: transparent; color: #ff4757; text-decoration: underline; border: none; font-weight: bold;");
        mainLayout->addWidget(forgotPassBtn);

        connect(studentLoginBtn, &QPushButton::clicked, this, &LoginDialog::handleStudentLogin);
        connect(profLoginBtn, &QPushButton::clicked, this, &LoginDialog::handleProfLogin);
        connect(toggleModeBtn, &QPushButton::clicked, [this](){
            const bool isProfMode = formStack->currentIndex() == 0;
            formStack->setCurrentIndex(isProfMode ? 1 : 0);
            modeTitle->setText(isProfMode ? "Staff & Head Portal Login" : "Student Portal Access");
            toggleModeBtn->setText(isProfMode ? "Are you a Student? Click to Login" : "Are you Staff / Head? Click to Login");
        });
        connect(forgotPassBtn, &QPushButton::clicked, this, &LoginDialog::handleForgotPassword);
    }

    UserRole getRole() const { return loggedRole; }
    int getStudentId() const { return loggedStudentId; }
    string getProfUser() const { return loggedProfUser; }

private:
    void handleForgotPassword() {
        if (authInProgress) return;
        QScopedValueRollback<bool> operation(authInProgress, true);
        ForgotPasswordDialog dialog(roster, profAccounts, headAccount, this);
        if (dialog.exec() != QDialog::Accepted) return;
        int role = dialog.recoveredRole();
        bool saved = role == 0 ? FileIO::saveStudents("students.txt", roster, worksheets)
            : role == 1 ? FileIO::saveProfessors(profFilename, profAccounts) : FileIO::saveHead(headFilename, headAccount);
        if (!saved) { dialog.restoreAccount(); Storage::report(this); return; }
        QMessageBox::information(this, "Password Reset", "Your new password was saved successfully.");
    }

    void handleProfLogin() {
        if (authInProgress) return;
        QScopedValueRollback<bool> operation(authInProgress, true);
        string user = profUser->text().trimmed().toStdString(), pass = profPass->text().toStdString();
        if (user == "Head" && Security::verify(pass, headAccount.password)) {
            if (headAccount.firstLogin || !headAccount.recoveryConfigured) {
                SetupSecurityDialog dialog(this, "Head Admin Security Setup");
                if (dialog.exec() != QDialog::Accepted) return;
                auto previous = headAccount;
                headAccount = {Security::hash(dialog.getPassword()), dialog.getQuestion(), Security::hash(Security::answerText(dialog.getAnswer())), false, true};
                if (!FileIO::saveHead(headFilename, headAccount)) { headAccount = previous; Storage::report(this); return; }
            }
            loggedRole = ROLE_HEAD; accept(); return;
        }
        auto found = profAccounts.find(user);
        if (found != profAccounts.end() && Security::verify(pass, found->second.password)) {
            if (found->second.firstLogin || !found->second.hasRecovery()) {
                SetupSecurityDialog dialog(this, "Professor Security Setup");
                if (dialog.exec() != QDialog::Accepted) return;
                auto previous = found->second;
                found->second = ProfAccount(dialog.getPassword(), false, dialog.getQuestion(), dialog.getAnswer());
                if (!FileIO::saveProfessors(profFilename, profAccounts)) { found->second = previous; Storage::report(this); return; }
            }
            loggedRole = ROLE_PROFESSOR; loggedProfUser = user; accept(); return;
        }
        QMessageBox::critical(this, "Login Failed", "Invalid username or password.");
    }

    void handleStudentLogin() {
        if (authInProgress) return;
        QScopedValueRollback<bool> operation(authInProgress, true);
        int id;
        if (!Storage::integer(studentIdInput->text().toStdString(), id, MAX_STUDENT_ID)) { QMessageBox::warning(this, "Invalid ID", "Enter a positive Student ID of up to 9 digits."); return; }
        auto found = find_if(roster.begin(), roster.end(), [id](const Student& student) { return student.getId() == id; });
        if (found == roster.end() || !Security::verify(studentPassInput->text().toStdString(), found->getPassword())) {
            QMessageBox::critical(this, "Login Failed", "Invalid Student ID or password."); return;
        }
        if (found->isFirstLogin() || !found->hasRecovery()) {
            SetupSecurityDialog dialog(this, "Student Security Setup");
            if (dialog.exec() != QDialog::Accepted) return;
            auto previous = *found;
            found->setPassword(dialog.getPassword()); found->setSecurityQA(dialog.getQuestion(), dialog.getAnswer()); found->setFirstLogin(false);
            if (!FileIO::saveStudents("students.txt", roster, worksheets)) { *found = previous; Storage::report(this); return; }
        }
        loggedRole = ROLE_STUDENT; loggedStudentId = id; accept();
    }
};

class MasterSubjectDialog : public QDialog {
private:
    vector<MasterSubject>& catalog;
    QTableWidget* table;
    QLineEdit *codeInput, *unitsInput;
    QComboBox *yearCombo, *semesterCombo;

public:
    MasterSubjectDialog(vector<MasterSubject>& cat, QWidget* parent = nullptr, int semester = 1, int year = 1)
        : QDialog(parent), catalog(cat) {
        setWindowTitle("Curriculum by Year and Semester"); setMinimumSize(820, 540);
        auto* layout = new QVBoxLayout(this);
        auto* info = new QLabel("Choose a year level and semester, then add course codes and credit units. To assign an older unassigned subject, select its row and add it to the chosen year.", this);
        info->setWordWrap(true); layout->addWidget(info);
        auto* form = new QFormLayout;
        yearCombo = makeYearCombo(this, year); yearCombo->setObjectName("curriculumYearSelector");
        semesterCombo = makeSemesterCombo(this, semester); semesterCombo->setObjectName("curriculumSemesterSelector");
        codeInput = new QLineEdit(this); codeInput->setObjectName("curriculumCourseCode"); codeInput->setPlaceholderText("Course Code (e.g. CS101)");
        unitsInput = new QLineEdit(this); unitsInput->setObjectName("curriculumUnits"); unitsInput->setPlaceholderText("Units (e.g. 3)");
        unitsInput->setValidator(new QIntValidator(1, numeric_limits<int>::max(), this));
        form->addRow("Year Level:", yearCombo); form->addRow("Semester:", semesterCombo);
        form->addRow("Course Code:", codeInput); form->addRow("Units:", unitsInput); layout->addLayout(form);
        auto* actions = new QHBoxLayout;
        auto* addBtn = makeButton("Add to Curriculum", this, "#2ed573"); addBtn->setObjectName("curriculumAddButton");
        auto* delBtn = makeButton("Remove Selected", this, "#ff4757", "#fff"); delBtn->setObjectName("curriculumRemoveButton");
        actions->addWidget(addBtn); actions->addWidget(delBtn); layout->addLayout(actions);
        table = new QTableWidget(this); table->setObjectName("curriculumTable");
        prepareTable(table, {"Year Level", "Semester", "Course Code", "Units"}, true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows); layout->addWidget(table);
        auto* saveBtn = addDialogButtons(this, layout, "Save Curriculum");
        connect(addBtn, &QPushButton::clicked, this, &MasterSubjectDialog::handleAdd);
        connect(delBtn, &QPushButton::clicked, this, &MasterSubjectDialog::handleDelete);
        connect(saveBtn, &QPushButton::clicked, this, &QDialog::accept);
        connect(yearCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] { refreshTable(); });
        connect(semesterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] { refreshTable(); });
        connect(table, &QTableWidget::cellClicked, this, [this](int row, int) {
            codeInput->setText(table->item(row, 2)->text()); unitsInput->setText(table->item(row, 3)->text());
        });
        refreshTable();
    }

private:
    void handleAdd() {
        string code = codeInput->text().trimmed().toStdString(); int units;
        if (code.empty() || !Storage::integer(unitsInput->text().toStdString(), units)) {
            QMessageBox::warning(this, "Input Error", "Provide a course code and complete positive units."); return;
        }
        const int year = yearCombo->currentData().toInt(), semester = semesterCombo->currentData().toInt();
        for (const auto& subject : catalog) if (subject.code == code && subject.semester == semester && subject.year == year) {
            QMessageBox::warning(this, "Duplicate", "Subject code already exists in this year and semester."); return;
        }
        auto legacy = find_if(catalog.begin(), catalog.end(), [&](const MasterSubject& subject) {
            return subject.code == code && subject.semester == semester && subject.year == 0;
        });
        if (legacy != catalog.end()) *legacy = {code, units, semester, year};
        else catalog.push_back({code, units, semester, year});
        codeInput->clear(); unitsInput->clear(); refreshTable();
    }
    void handleDelete() {
        int row = table->currentRow(); if (row < 0) return;
        const string code = table->item(row, 2)->text().toStdString();
        const int year = table->item(row, 0)->data(Qt::UserRole).toInt(), semester = semesterCombo->currentData().toInt();
        catalog.erase(remove_if(catalog.begin(), catalog.end(), [&](const MasterSubject& subject) {
            return subject.code == code && subject.semester == semester && subject.year == year;
        }), catalog.end()); refreshTable();
    }
    void refreshTable() {
        table->setRowCount(0);
        for (const auto& subject : curriculumForYear(catalog, yearCombo->currentData().toInt())) {
            if (subject.semester != semesterCombo->currentData().toInt()) continue;
            int row = table->rowCount(); table->insertRow(row);
            auto* year = readOnlyItem(yearText(subject.year)); year->setData(Qt::UserRole, subject.year);
            table->setItem(row, 0, year); table->setItem(row, 1, readOnlyItem(semesterText(subject.semester)));
            table->setItem(row, 2, readOnlyItem(QString::fromStdString(subject.code)));
            table->setItem(row, 3, readOnlyItem(QString::number(subject.units)));
        }
    }
};

class StudentFormDialog : public QDialog {
private:
    QLineEdit *idInput, *nameInput;
    QComboBox *programInput, *yearInput, *sectionInput;
    QLabel* groupPreview;
    vector<ClassGroup> availableGroups;

    void refreshGroupPreview() {
        const QString code = getGroup();
        groupPreview->setText(code.isEmpty() ? (availableGroups.empty() ? "Create a class group first" : "Choose program, year level and section") : code);
    }
    void refreshSections() {
        QSignalBlocker blocker(sectionInput);
        sectionInput->clear(); sectionInput->addItem("Select section", "");
        set<QString> sections;
        for (const auto& group : availableGroups)
            if (group.program == getProgram() && group.year == getYear()) sections.insert(QString::fromStdString(group.section));
        for (const auto& section : sections) sectionInput->addItem(section, section);
        sectionInput->setEnabled(!sections.empty()); refreshGroupPreview();
    }
    void refreshYears() {
        QSignalBlocker blocker(yearInput);
        yearInput->clear(); yearInput->addItem("Select year level", 0);
        set<int> years;
        for (const auto& group : availableGroups) if (group.program == getProgram()) years.insert(group.year);
        for (int year : years) yearInput->addItem(QString("Year %1").arg(year), year);
        yearInput->setEnabled(!years.empty()); refreshSections();
    }
public:
    StudentFormDialog(QWidget* parent = nullptr, bool editMode = false, int id = 0, QString name = "", int year = 0, QString section = "", QString program = "", const vector<ClassGroup>& groups = {})
        : QDialog(parent) {
        set<QString> codes;
        for (const auto& group : groups) if (!group.code().isEmpty() && codes.insert(group.code()).second)
            availableGroups.push_back({normalizeProgram(QString::fromStdString(group.program)).toStdString(), group.year, normalizeSection(QString::fromStdString(group.section)).toStdString()});
        setWindowTitle(editMode ? "Edit Student Record" : "Add New Student"); setMinimumWidth(520);
        auto* layout = new QVBoxLayout(this); auto* form = new QFormLayout;
        idInput = new QLineEdit(this); idInput->setPlaceholderText("e.g. 1001");
        idInput->setValidator(new QIntValidator(1, MAX_STUDENT_ID, this)); idInput->setMaxLength(9);
        nameInput = new QLineEdit(this); nameInput->setPlaceholderText("First & Last Name");
        programInput = new QComboBox(this); programInput->setObjectName("studentProgram"); programInput->addItem("Select program", "");
        set<QString> programs;
        for (const auto& group : availableGroups) programs.insert(QString::fromStdString(group.program));
        for (const auto& value : programs) programInput->addItem(value, value);
        programInput->setEnabled(!programs.empty());
        yearInput = new QComboBox(this); yearInput->setObjectName("studentYear");
        sectionInput = new QComboBox(this); sectionInput->setObjectName("studentSection");
        groupPreview = new QLabel(this); groupPreview->setObjectName("classGroupPreview");
        groupPreview->setStyleSheet("color: #00d2ff; font-weight: bold;");
        if (editMode) { idInput->setText(QString::number(id)); idInput->setDisabled(true); nameInput->setText(name); }
        form->addRow("Student ID:", idInput); form->addRow("Full Name:", nameInput);
        form->addRow("Program:", programInput); form->addRow("Year Level:", yearInput); form->addRow("Section:", sectionInput);
        form->addRow("Class Group:", groupPreview); layout->addLayout(form);
        auto* help = new QLabel("Choose an existing class group. To add a new class, use Create Class Group on the roster.", this);
        help->setWordWrap(true); help->setStyleSheet("color: #aaa; font-size: 15px;"); layout->addWidget(help);
        connect(programInput, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] { refreshYears(); });
        connect(yearInput, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] { refreshSections(); });
        connect(sectionInput, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] { refreshGroupPreview(); });
        refreshYears();
        int index = programInput->findData(normalizeProgram(program)); programInput->setCurrentIndex(index >= 0 ? index : 0);
        index = yearInput->findData(year); yearInput->setCurrentIndex(index >= 0 ? index : 0);
        index = sectionInput->findData(normalizeSection(section)); sectionInput->setCurrentIndex(index >= 0 ? index : 0);
        refreshGroupPreview();
        auto* saveBtn = addDialogButtons(this, layout, editMode ? "Update" : "Save Student");
        saveBtn->setEnabled(!availableGroups.empty());
        connect(saveBtn, &QPushButton::clicked, this, [this] {
            if (!idInput->hasAcceptableInput() || nameInput->text().trimmed().isEmpty() || getGroup().isEmpty()) {
                QMessageBox::warning(this, "Input Error", "Enter a valid student ID and name, then choose an existing program, year level and section."); return;
            }
            accept();
        });
    }
    int getId() const { return idInput->text().toInt(); }
    string getName() const { return nameInput->text().trimmed().toStdString(); }
    int getYear() const { return yearInput->currentData().toInt(); }
    string getProgram() const { return programInput->currentData().toString().toStdString(); }
    string getSection() const { return sectionInput->currentData().toString().toStdString(); }
    QString getGroup() const {
        const QString code = classGroupCode(programInput->currentData().toString(), getYear(), sectionInput->currentData().toString());
        return any_of(availableGroups.begin(), availableGroups.end(), [&](const ClassGroup& group) { return group.code() == code; }) ? code : QString();
    }
};

class ClassGroupDialog : public QDialog {
public:
    QLineEdit *programInput, *sectionInput;
    QComboBox* yearInput; QLabel* preview;
    ClassGroupDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle("Create Class Group"); setMinimumWidth(520);
        auto* layout = new QVBoxLayout(this); auto* form = new QFormLayout;
        programInput = new QLineEdit(this); programInput->setPlaceholderText("e.g. BSIS"); programInput->setMaxLength(16);
        yearInput = new QComboBox(this); yearInput->addItem("Select year level", 0);
        for (int year=1; year<=4; ++year) yearInput->addItem(yearText(year), year);
        sectionInput = new QLineEdit(this); sectionInput->setPlaceholderText("e.g. 04"); sectionInput->setMaxLength(8);
        preview = new QLabel(this); preview->setStyleSheet("color: #00d2ff; font-weight: bold;");
        form->addRow("Program:",programInput); form->addRow("Year Level:",yearInput); form->addRow("Section:",sectionInput); form->addRow("Class Group:",preview);
        layout->addLayout(form);
        auto refresh = [this] { const auto code = group().code(); preview->setText(code.isEmpty() ? "Complete all class fields" : code); };
        connect(programInput,&QLineEdit::textChanged,this,[refresh] { refresh(); });
        connect(sectionInput,&QLineEdit::textChanged,this,[refresh] { refresh(); });
        connect(yearInput,QOverload<int>::of(&QComboBox::currentIndexChanged),this,[refresh] { refresh(); }); refresh();
        auto* save = addDialogButtons(this,layout,"Create Class Group");
        connect(save,&QPushButton::clicked,this,[this] {
            if (group().code().isEmpty()) { QMessageBox::warning(this,"Class Required","Enter a valid program, year level and section."); return; }
            accept();
        });
    }
    ClassGroup group() const { return {normalizeProgram(programInput->text()).toStdString(),yearInput->currentData().toInt(),normalizeSection(sectionInput->text()).toStdString()}; }
};

class MeetTeamDialog : public QDialog {
public:
    MeetTeamDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle("Meet the Team"); setMinimumWidth(560);
        auto* layout = new QVBoxLayout(this); layout->setSpacing(18);
        auto* appTitle = new QLabel("Student Management System",this);
        appTitle->setObjectName("teamAppTitle"); appTitle->setWordWrap(true); appTitle->setAlignment(Qt::AlignCenter);
        appTitle->setStyleSheet("font-size: 30px; color: #00d2ff; font-weight: bold;"); layout->addWidget(appTitle);
        auto* teamTitle = new QLabel("Meet the Team",this);
        teamTitle->setObjectName("teamSubtitle"); teamTitle->setWordWrap(true); teamTitle->setAlignment(Qt::AlignCenter);
        teamTitle->setStyleSheet("font-size: 22px; font-weight: bold;"); layout->addWidget(teamTitle);
        auto* version = new QLabel(QString("Version %1").arg(QCoreApplication::applicationVersion()),this);
        version->setObjectName("teamVersion"); version->setAlignment(Qt::AlignCenter);
        version->setStyleSheet("font-size: 15px; color: #aaa;"); layout->addWidget(version);
        auto* developer = new QLabel("Leader, Designer, and Developer",this); developer->setStyleSheet("font-weight: bold; color: #a55eea;"); layout->addWidget(developer);
        layout->addWidget(new QLabel("Raphael Solis",this));
        auto* paper = new QLabel("Creation of paper",this); paper->setStyleSheet("font-weight: bold; color: #70a1ff;"); layout->addWidget(paper);
        auto* names = new QLabel("Alde, Keith\nBangcore, Joel\nResulta, Lloyd\nResulta, Ronald\nSolis, Raphael",this); names->setObjectName("paperMembers"); layout->addWidget(names);
        auto* close = makeButton("Close",this,"#33334d","#fff"); layout->addWidget(close); connect(close,&QPushButton::clicked,this,&QDialog::accept);
    }
};

class AssessmentDialog : public QDialog {
    QComboBox* category;
    QLineEdit *name, *total;
    Grading::Assessment assessment;

public:
    AssessmentDialog(Grading::Period period, const Grading::Assessment* existing, double highestScore, QWidget* parent)
        : QDialog(parent), assessment{Grading::Quiz, {}, 0, period} {
        setWindowTitle(QString(existing ? "Edit Assessment · %1" : "Add Assessment · %1").arg(Grading::periodNames[period]));
        auto* layout = new QVBoxLayout(this);
        auto* form = new QFormLayout;
        name = new QLineEdit(this);
        category = new QComboBox(this);
        for (const auto type : {Grading::Quiz, Grading::examFor(period), Grading::PerformanceTask, Grading::Attendance})
            category->addItem(Grading::categoryNames[type], int(type));
        total = new QLineEdit(this);
        total->setInputMethodHints(Qt::ImhFormattedNumbersOnly);
        if (existing) {
            name->setText(existing->name); category->setCurrentIndex(category->findData(int(existing->category)));
            total->setText(Grading::pointsText(existing->total));
        }
        form->addRow("Assessment name", name);
        form->addRow("Category", category);
        form->addRow("Total points", total);
        layout->addLayout(form);
        auto* save = addDialogButtons(this, layout, existing ? "Update Assessment" : "Add Assessment");
        connect(save, &QPushButton::clicked, this, [this, highestScore] {
            const QString title = name->text().trimmed();
            bool ok;
            const double points = total->text().trimmed().toDouble(&ok);
            if (title.isEmpty() || !ok || !isfinite(points) || points <= 0) {
                QMessageBox::warning(this, "Invalid Assessment", "Enter a name and a total greater than zero.");
                return;
            }
            if (points < highestScore) {
                QMessageBox::warning(this, "Total Below a Score",
                    QString("The highest entered score is %1. Correct that score before lowering the total.")
                        .arg(Grading::pointsText(highestScore)));
                return;
            }
            assessment.category = static_cast<Grading::Category>(category->currentData().toInt());
            assessment.name = title;
            assessment.total = points;
            accept();
        });
        name->setFocus();
    }

    Grading::Assessment value() const { return assessment; }
};

class GradeWeightsDialog : public QDialog {
    Grading::Criteria weights;

public:
    GradeWeightsDialog(const Grading::Criteria& initial, QWidget* parent) : QDialog(parent), weights(initial) {
        setWindowTitle("Grading Weights");
        auto* layout = new QVBoxLayout(this);
        auto* courseBox = new QGroupBox("Subject weights · total 100%", this);
        auto* courseForm = new QFormLayout(courseBox);
        auto* examBox = new QGroupBox("Exam split · total 100%", this);
        auto* examForm = new QFormLayout(examBox);
        auto addWeight = [](QFormLayout* form, const QString& label, double value) {
            auto* input = new QDoubleSpinBox;
            input->setRange(0, 100);
            input->setDecimals(2);
            input->setSuffix("%");
            input->setValue(value);
            form->addRow(label, input);
            return input;
        };
        auto* quizzes = addWeight(courseForm, "Quizzes", weights.quizzes);
        auto* exams = addWeight(courseForm, "Exams", weights.exams);
        auto* tasks = addWeight(courseForm, "Performance Tasks / Activities", weights.performance);
        auto* attendance = addWeight(courseForm, "Attendance", weights.attendance);
        auto* midterm = addWeight(examForm, "Midterm Exam", weights.midterm);
        auto* finals = addWeight(examForm, "Final Exam", weights.finals);
        layout->addWidget(courseBox);
        layout->addWidget(examBox);
        auto* save = addDialogButtons(this, layout, "Apply Weights");
        connect(save, &QPushButton::clicked, this, [=] {
            const Grading::Criteria edited{quizzes->value(), exams->value(), tasks->value(), attendance->value(),
                                           midterm->value(), finals->value()};
            if (!edited.valid()) {
                QMessageBox::warning(this, "Invalid Weights",
                    "The subject weights must add up to 100%, and the exam split must add up to 100%.");
                return;
            }
            weights = edited;
            accept();
        });
    }

    Grading::Criteria value() const { return weights; }
};

static QString studentLabel(const Student& student) {
    return QString("%1 (#%2)").arg(QString::fromStdString(student.getName())).arg(student.getId());
}

static void sizeStudentHeader(QTableWidget* table, const vector<Student>& students) {
    table->verticalHeader()->ensurePolished();
    auto font = table->verticalHeader()->font();
    font.setBold(true);
    const QFontMetrics metrics(font);
    int width = 244;
    for (const auto& student : students) width = max(width, metrics.horizontalAdvance(studentLabel(student)) + 32);
    table->verticalHeader()->setFixedWidth(min(width, 320));
}

class GradeGrid : public QTableWidget {
public:
    using QTableWidget::QTableWidget;

    void finishEditing() {
        if (state() != EditingState) return;
        for (auto* editor : viewport()->findChildren<QLineEdit*>(QString(), Qt::FindDirectChildrenOnly)) {
            if (editor->isHidden()) continue;
            commitData(editor);
            closeEditor(editor, QAbstractItemDelegate::NoHint);
            return;
        }
    }

protected:
    void keyPressEvent(QKeyEvent* event) override {
        if (event->key() == Qt::Key_Delete && event->modifiers() == Qt::NoModifier && state() != EditingState) {
            for (auto* cell : selectedItems())
                if (cell->flags() & Qt::ItemIsEditable) cell->setText({});
            event->accept();
            return;
        }
        QTableWidget::keyPressEvent(event);
    }
};

static QTabBar* makePeriodTabs(QWidget* parent, const char* name) {
    auto* tabs = new QTabBar(parent);
    tabs->setObjectName(name);
    tabs->setExpanding(false);
    for (const auto& label : Grading::periodNames) tabs->addTab(label);
    tabs->setStyleSheet(
        "QTabBar::tab { background-color: #252538; color: #e0e0e0; padding: 8px 16px;"
        " min-width: 95px; border-bottom: 2px solid #252538; }"
        "QTabBar::tab:selected { color: #00d2ff; font-weight: bold; border-bottom-color: #00d2ff; }");
    return tabs;
}

class AttendanceMeetingDialog : public QDialog {
    Grading::Assessment meeting;

public:
    AttendanceMeetingDialog(Grading::Period period, const Grading::Assessment* existing, const set<QDate>& usedDates,
                            QWidget* parent)
        : QDialog(parent), meeting{Grading::Attendance, {}, 10, period, Grading::AttendanceMeeting{QDate::currentDate()}} {
        if (existing) meeting = *existing;
        setWindowTitle(existing ? "Edit Attendance Meeting" : "Add Attendance Meeting");
        auto* layout = new QVBoxLayout(this);
        auto* form = new QFormLayout;
        auto* date = new QDateEdit(meeting.attendance->date, this);
        date->setObjectName("attendanceMeetingDate");
        date->setCalendarPopup(true);
        date->setDisplayFormat("MMM d, yyyy");
        form->addRow("Date", date);
        auto* total = new QLineEdit(Grading::pointsText(meeting.total), this);
        total->setObjectName("attendanceMeetingPoints");
        total->setInputMethodHints(Qt::ImhFormattedNumbersOnly);
        form->addRow("Possible points", total);

        array<QDoubleSpinBox*, Grading::AttendanceMarkCount - 1> credits;
        for (int i = 0; i < int(credits.size()); ++i) {
            auto* box = new QDoubleSpinBox(this);
            box->setRange(0, 100);
            box->setSuffix("%");
            box->setValue(meeting.attendance->credit[i]);
            box->setObjectName("attendanceCredit" + Grading::attendanceCodes[i + 1]);
            form->addRow(Grading::attendanceCodes[i + 1] + " credit", box);
            credits[i] = box;
        }
        layout->addLayout(form);
        layout->addWidget(new QLabel("Present earns all possible points.", this));
        auto* save = addDialogButtons(this, layout, existing ? "Apply Changes" : "Add Meeting");
        connect(save, &QPushButton::clicked, this, [this, date, total, usedDates, credits] {
            bool ok;
            const double points = total->text().trimmed().toDouble(&ok);
            if (!ok || !isfinite(points) || points <= 0) {
                QMessageBox::warning(this, "Invalid Points", "Enter a positive number for possible points.");
                return;
            }
            if (usedDates.count(date->date())) {
                QMessageBox::warning(this, "Date Already Used", "This period already has an attendance meeting for that date.");
                return;
            }
            meeting.total = points;
            meeting.attendance->date = date->date();
            meeting.name = "Attendance " + date->date().toString(Qt::ISODate);
            for (size_t i = 0; i < credits.size(); ++i) meeting.attendance->credit[i] = credits[i]->value();
            accept();
        });
    }

    Grading::Assessment value() const { return meeting; }
};

class AttendanceSheetDialog : public QDialog {
    vector<Student> students;
    const Grading::Worksheets& worksheets;
    const int year, semester;
    const QString group;
    Grading::WorksheetDrafts drafts;
    set<string> changedCourses;
    vector<size_t> meetings;
    Grading::Period period = Grading::Midterm;
    string courseCode;
    GradeGrid* table;
    QComboBox* course;
    QTabBar* periods;
    QLabel* weight;
    QLabel* status;
    QPushButton *editMeeting, *removeMeeting, *saveSheet;

public:
    AttendanceSheetDialog(vector<Student> roster, const vector<MasterSubject>& catalog, const Grading::Worksheets& existing,
                          int level, const QString& classGroup, int term, QWidget* parent,
                          const function<bool(const Grading::WorksheetDrafts&, const set<string>&)>& save)
        : QDialog(parent), students(std::move(roster)), worksheets(existing), year(level), semester(term), group(classGroup) {
        setWindowTitle("Attendance Sheet · " + (group == "__legacy__" ? yearText(year) : group) + " · " + semesterText(semester));
        const auto* screen = parent ? parent->screen() : QApplication::primaryScreen();
        resize(QSize(1260, 800).boundedTo(screen->availableGeometry().size()));
        setWindowFlag(Qt::WindowMaximizeButtonHint);
        setWindowState(windowState() | Qt::WindowMaximized);

        auto* layout = new QVBoxLayout(this);
        auto* subjects = new QHBoxLayout;
        course = new QComboBox(this);
        course->setObjectName("attendanceSubject");
        for (const auto& subject : catalog)
            if (subject.semester == semester) course->addItem(QString::fromStdString(subject.code));
        subjects->addWidget(new QLabel("Subject", this));
        subjects->addWidget(course, 1);
        weight = new QLabel(this);
        subjects->addWidget(weight);
        layout->addLayout(subjects);

        periods = makePeriodTabs(this, "attendancePeriods");
        layout->addWidget(periods);
        auto* actions = new QHBoxLayout;
        auto* addMeeting = makeButton("Add Meeting", this, "#252538", "#00d2ff", 8);
        editMeeting = makeButton("Edit Meeting", this, "#252538", "#fff", 8);
        removeMeeting = makeButton("Remove Meeting", this, "#252538", "#ff808b", 8);
        actions->addWidget(addMeeting);
        actions->addWidget(editMeeting);
        actions->addWidget(removeMeeting);
        actions->addStretch();
        layout->addLayout(actions);

        auto* legend = new QLabel("Blank = Present    A = Absent    NR = No response    L = Late", this);
        legend->setWordWrap(true);
        layout->addWidget(legend);

        table = new GradeGrid(this);
        table->setObjectName("attendanceTable");
        prepareTable(table, {});
        table->horizontalHeader()->setStretchLastSection(false);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        table->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
        table->verticalHeader()->setDefaultSectionSize(36);
        sizeStudentHeader(table, students);
        table->verticalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        table->setStyleSheet("QHeaderView::section { padding: 5px 8px; } QLineEdit { min-height: 0; padding: 2px 6px; }");
        table->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed);
        layout->addWidget(table, 1);
        status = new QLabel(this);
        status->setWordWrap(true);
        layout->addWidget(status);
        saveSheet = addDialogButtons(this, layout, "Save Attendance");
        for (auto* button : findChildren<QPushButton*>()) button->setAutoDefault(false);

        connect(course, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
            table->finishEditing();
            showCourse();
        });
        connect(periods, &QTabBar::currentChanged, this, [this](int index) {
            table->finishEditing();
            period = static_cast<Grading::Period>(index);
            refresh();
        });
        connect(addMeeting, &QPushButton::clicked, this, [this] { openMeeting(-1); });
        connect(editMeeting, &QPushButton::clicked, this, [this] { openMeeting(table->currentColumn()); });
        connect(removeMeeting, &QPushButton::clicked, this, &AttendanceSheetDialog::removeSelectedMeeting);
        connect(table, &QTableWidget::currentCellChanged, this, &AttendanceSheetDialog::updateButtons);
        connect(table, &QTableWidget::cellChanged, this, &AttendanceSheetDialog::updateMark);
        connect(saveSheet, &QPushButton::clicked, this, [this, save] {
            table->finishEditing();
            if (!changedCourses.empty() && save(drafts, changedCourses)) accept();
        });
        showCourse();
    }

private:
    Grading::Worksheet& sheet() { return drafts.at(courseCode); }

    void showCourse() {
        courseCode = course->currentText().toStdString();
        const auto original = worksheets.find({year, group, semester, courseCode});
        if (original == worksheets.end()) drafts.try_emplace(courseCode);
        else drafts.try_emplace(courseCode, original->second);
        weight->setText(QString("Grading weight: %1%").arg(sheet().criteria.attendance));
        refresh();
    }

    void refresh(const QDate& selected = {}) {
        const QSignalBlocker blocker(table);
        table->clear();
        meetings.clear();
        const auto& assessments = sheet().assessments;
        for (size_t i = 0; i < assessments.size(); ++i)
            if (assessments[i].attendance && assessments[i].period == period) meetings.push_back(i);
        sort(meetings.begin(), meetings.end(), [&](size_t a, size_t b) {
            return assessments[a].attendance->date < assessments[b].attendance->date;
        });

        table->setColumnCount(int(meetings.size()));
        table->setRowCount(int(students.size()));
        for (int row = 0; row < table->rowCount(); ++row) {
            auto* name = new QTableWidgetItem(studentLabel(students[row]));
            name->setToolTip(name->text());
            table->setVerticalHeaderItem(row, name);
        }
        for (int column = 0; column < table->columnCount(); ++column) {
            const auto& item = assessments[meetings[column]];
            const auto& meeting = *item.attendance;
            auto* header = new QTableWidgetItem(meeting.date.toString("MMM d, yyyy") + "\n" + Grading::pointsText(item.total) + " pts");
            header->setToolTip(QString("A: %1%   NR: %2%   L: %3%").arg(meeting.credit[0]).arg(meeting.credit[1]).arg(meeting.credit[2]));
            table->setHorizontalHeaderItem(column, header);
            table->setColumnWidth(column, 146);
            for (int row = 0; row < table->rowCount(); ++row) {
                auto* cell = new QTableWidgetItem;
                cell->setTextAlignment(Qt::AlignCenter);
                setMarkText(*cell, meeting, students[row].getId());
                table->setItem(row, column, cell);
            }
            if (selected == meeting.date) table->setCurrentCell(0, column);
        }
        status->setText(meetings.empty() ? "Add a meeting date to start recording attendance."
                                       : "Use Delete to mark selected cells present. A dash means no mark has been recorded.");
        updateButtons();
    }

    void setMarkText(QTableWidgetItem& cell, const Grading::AttendanceMeeting& meeting, int id) const {
        const auto entry = meeting.marks.find(id);
        const bool recorded = entry != meeting.marks.end();
        cell.setText(recorded ? Grading::attendanceCodes[entry->second] : "—");
        cell.setToolTip(recorded ? QString() : QString("No attendance recorded for this student on this date."));
    }

    void updateMark(int row, int column) {
        const QSignalBlocker blocker(table);
        auto& meeting = *sheet().assessments[meetings[column]].attendance;
        const int id = students[row].getId();
        auto* cell = table->item(row, column);
        const auto mark = Grading::attendanceMark(cell->text().trimmed().toUpper());
        if (mark) {
            const auto previous = meeting.marks.find(id);
            if (previous == meeting.marks.end() || previous->second != *mark) {
                meeting.marks[id] = *mark;
                sheet().pendingAttendance.insert(id);
                changedCourses.insert(courseCode);
            }
            status->setText("Use Delete to mark selected cells present. A dash means no mark has been recorded.");
        } else {
            status->setText("Enter A, NR or L, or leave the cell blank for present.");
        }
        setMarkText(*cell, meeting, id);
        updateButtons();
    }

    void updateButtons() {
        const bool selected = table->currentColumn() >= 0 && table->currentColumn() < table->columnCount();
        editMeeting->setEnabled(selected);
        removeMeeting->setEnabled(selected);
        saveSheet->setEnabled(!changedCourses.empty());
    }

    void recordChangedMeeting(const Grading::AttendanceMeeting& meeting) {
        for (const auto& entry : meeting.marks) sheet().pendingAttendance.insert(entry.first);
        changedCourses.insert(courseCode);
    }

    void openMeeting(int column) {
        table->finishEditing();
        set<QDate> usedDates;
        for (int i = 0; i < int(meetings.size()); ++i)
            if (i != column) usedDates.insert(sheet().assessments[meetings[i]].attendance->date);
        auto* previous = column >= 0 ? &sheet().assessments[meetings[column]] : nullptr;
        AttendanceMeetingDialog dialog(period, previous, usedDates, this);
        if (dialog.exec() != QDialog::Accepted) return;
        auto edited = dialog.value();
        const auto date = edited.attendance->date;
        if (previous) {
            if (edited.total == previous->total && date == previous->attendance->date
                && edited.attendance->credit == previous->attendance->credit) return;
            *previous = std::move(edited);
            recordChangedMeeting(*previous->attendance);
        } else {
            for (const auto& student : students) edited.attendance->marks.emplace(student.getId(), Grading::Present);
            recordChangedMeeting(*edited.attendance);
            sheet().addAssessment(std::move(edited));
        }
        refresh(date);
    }

    void removeSelectedMeeting() {
        table->finishEditing();
        const int column = table->currentColumn();
        if (column < 0) return;
        const size_t index = meetings[column];
        const auto& meeting = *sheet().assessments[index].attendance;
        if (QMessageBox::question(this, "Remove Attendance Meeting",
            QString("Remove the meeting and its attendance marks for %1?").arg(meeting.date.toString("MMM d, yyyy")),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
        recordChangedMeeting(meeting);
        sheet().removeAssessment(index);
        refresh();
    }
};

class GradeSheetDialog : public QDialog {
    enum ResultColumn { PeriodPercentage, PeriodGrade, SubjectPercentage, SubjectGrade };
    using Drafts = Grading::WorksheetDrafts;
    using MissingScore = array<QString, 4>;

    vector<Student> students;
    const Grading::Worksheets& worksheets;
    const int year, semester;
    const QString group;
    Drafts drafts;
    set<string> changedCourses;
    set<pair<int, int>> invalidCells;
    vector<size_t> visibleAssessments;
    bool hasAttendanceMeetings = false;
    Grading::Period period = Grading::Midterm;
    string courseCode;
    QComboBox* course;
    QTabBar* periods;
    GradeGrid* table;
    QLabel *weightsLabel, *scoreHelp;
    QPushButton *editAssessment, *removeAssessment, *saveSheet;

public:
    GradeSheetDialog(vector<Student> roster, const vector<MasterSubject>& catalog, const Grading::Worksheets& existing,
                     int level, const QString& classGroup, int term, QWidget* parent,
                     const function<bool(const string&)>& verifyPassword,
                     const function<bool(const Drafts&, const set<string>&)>& save)
        : QDialog(parent), students(std::move(roster)), worksheets(existing), year(level), semester(term), group(classGroup) {
        setWindowTitle("Grading Sheet · " + (group == "__legacy__" ? yearText(year) : group) + " · " + semesterText(semester));
        const auto* screen = parent ? parent->screen() : QApplication::primaryScreen();
        resize(QSize(1520, 900).boundedTo(screen->availableGeometry().size()));
        setWindowFlag(Qt::WindowMaximizeButtonHint);
        setWindowState(windowState() | Qt::WindowMaximized);
        auto* layout = new QVBoxLayout(this);
        auto* top = new QHBoxLayout;
        course = new QComboBox(this);
        course->setObjectName("gradeSheetSubjectSelector");
        for (const auto& subject : catalog) {
            if (subject.semester != semester) continue;
            const auto code = QString::fromStdString(subject.code);
            course->addItem(code);
        }
        auto* editWeights = makeButton("Edit Weights", this, "#252538", "#00d2ff", 8);
        top->addWidget(new QLabel("Subject", this)); top->addWidget(course, 1); top->addWidget(editWeights);
        layout->addLayout(top);
        weightsLabel = new QLabel(this);
        weightsLabel->setWordWrap(true);
        layout->addWidget(weightsLabel);

        periods = makePeriodTabs(this, "gradeSheetPeriodTabs");
        layout->addWidget(periods);

        auto* actions = new QHBoxLayout;
        auto* add = makeButton("Add Assessment", this, "#252538", "#00d2ff", 8);
        editAssessment = makeButton("Edit Assessment", this, "#252538", "#fff", 8);
        removeAssessment = makeButton("Remove Assessment", this, "#252538", "#ff808b", 8);
        actions->addWidget(add); actions->addWidget(editAssessment); actions->addWidget(removeAssessment); actions->addStretch();
        layout->addLayout(actions);

        table = new GradeGrid(this);
        table->setObjectName("gradeSheetTable");
        prepareTable(table, {});
        table->horizontalHeader()->setStretchLastSection(false);
        table->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
        table->verticalHeader()->setDefaultSectionSize(38);
        sizeStudentHeader(table, students);
        table->verticalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        table->setStyleSheet("QHeaderView::section { padding: 6px 9px; }"
                             "QLineEdit { min-height: 0; padding: 2px 6px; }");
        table->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed
                               | QAbstractItemView::AnyKeyPressed);
        layout->addWidget(table, 1);
        scoreHelp = new QLabel(this);
        scoreHelp->setWordWrap(true);
        layout->addWidget(scoreHelp);
        saveSheet = addDialogButtons(this, layout, "Save Grades");
        for (auto* button : findChildren<QPushButton*>()) button->setAutoDefault(false);

        connect(course, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
            table->finishEditing();
            if (invalidCells.empty()) showCourse();
            else {
                QSignalBlocker blocker(course);
                course->setCurrentText(QString::fromStdString(courseCode));
                table->setFocus();
            }
        });
        connect(periods, &QTabBar::currentChanged, this, [this](int index) {
            table->finishEditing();
            if (!invalidCells.empty()) {
                const QSignalBlocker blocker(periods);
                periods->setCurrentIndex(period);
                table->setFocus();
                return;
            }
            period = static_cast<Grading::Period>(index);
            refreshGrid();
        });
        connect(add, &QPushButton::clicked, this, [this] { openAssessment(-1); });
        connect(editAssessment, &QPushButton::clicked, this, [this] { openAssessment(selectedAssessment()); });
        connect(removeAssessment, &QPushButton::clicked, this, [this] {
            table->finishEditing();
            const int column = selectedAssessment();
            if (column < 0 || !invalidCells.empty()) return;
            sheet().removeAssessment(visibleAssessments[column]);
            changedCourses.insert(courseCode);
            refreshGrid(min(column, int(visibleAssessments.size()) - 2));
        });
        connect(editWeights, &QPushButton::clicked, this, [this] {
            table->finishEditing();
            GradeWeightsDialog dialog(sheet().criteria, this);
            if (dialog.exec() != QDialog::Accepted) return;
            sheet().criteria = dialog.value();
            changedCourses.insert(courseCode);
            refreshWeights();
            const QSignalBlocker blocker(table);
            for (int row = 0; row < table->rowCount(); ++row) updateGrades(row);
        });
        connect(table, &QTableWidget::cellChanged, this, &GradeSheetDialog::updateScore);
        connect(table, &QTableWidget::currentCellChanged, this, [this] { updateControls(); });
        connect(saveSheet, &QPushButton::clicked, this, [this, verifyPassword, save] {
            table->finishEditing();
            if (!invalidCells.empty()) return;
            auto updates = changedCourses;
            if (!sheet().pendingAttendance.empty()) updates.insert(courseCode);
            auto subjects = updates;
            if (subjects.empty()) {
                if (sheet().assessments.empty()) {
                    QMessageBox::warning(this, "No Assessments", "Add an assessment for this subject before saving grades.");
                    return;
                }
                subjects.insert(courseCode);
            }
            const auto missing = missingScores(subjects);
            if (!missing.empty()) {
                showMissingScores(missing);
                return;
            }
            if (!confirmSave(subjects, verifyPassword)) return;
            if (updates.empty() || save(drafts, updates)) accept();
        });
        showCourse();
    }

private:
    vector<MissingScore> missingScores(const set<string>& subjects) const {
        vector<MissingScore> missing;
        for (const auto& code : subjects) {
            const auto& draft = drafts.at(code);
            const QString subject = QString::fromStdString(code);
            for (const auto& student : students) {
                for (size_t column = 0; column < draft.assessments.size(); ++column) {
                    if (draft.score(student.getId(), column)) continue;
                    const auto& item = draft.assessments[column];
                    missing.push_back({studentLabel(student), subject, Grading::periodNames[item.period], item.name});
                }
            }
        }
        return missing;
    }

    void showMissingScores(const vector<MissingScore>& missing) {
        QDialog dialog(this);
        dialog.setWindowTitle("Incomplete Grades");
        dialog.resize(QSize(820, 440).boundedTo(screen()->availableGeometry().size()));
        auto* layout = new QVBoxLayout(&dialog);
        auto* message = new QLabel("Not all students are graded. Enter the scores listed below before saving.", &dialog);
        message->setWordWrap(true);
        layout->addWidget(message);

        auto* scores = new QTableWidget(&dialog);
        scores->setObjectName("missingScoresTable");
        prepareTable(scores, {"Student", "Subject", "Period", "Assessment"}, true);
        scores->setRowCount(int(missing.size()));
        for (int row = 0; row < scores->rowCount(); ++row) {
            for (int column = 0; column < scores->columnCount(); ++column) {
                const auto& value = missing[row][column];
                auto* cell = readOnlyItem(value);
                cell->setToolTip(value);
                scores->setItem(row, column, cell);
            }
        }
        layout->addWidget(scores, 1);
        auto* back = makeButton("Back to Grading Sheet", &dialog, "#252538", "#fff");
        layout->addWidget(back);
        connect(back, &QPushButton::clicked, &dialog, &QDialog::accept);
        dialog.exec();
    }

    bool confirmSave(const set<string>& subjects, const function<bool(const string&)>& verifyPassword) {
        QStringList codes;
        for (const auto& subject : subjects) codes << QString::fromStdString(subject);

        QDialog dialog(this);
        dialog.setWindowTitle("Confirm Grades");
        dialog.setMinimumWidth(470);
        auto* layout = new QVBoxLayout(&dialog);
        auto* prompt = new QLabel(QString("Are all scores and grading weights correct?\n"
                                          "Enter your password to save grades for %1.").arg(codes.join(", ")), &dialog);
        prompt->setTextFormat(Qt::PlainText);
        prompt->setWordWrap(true);
        layout->addWidget(prompt);
        auto* form = new QFormLayout;
        auto* password = makePasswordInput(&dialog);
        password->setObjectName("gradeSavePassword");
        form->addRow("Password", password);
        layout->addLayout(form);
        auto* error = new QLabel(&dialog);
        error->setStyleSheet("color: #ff808b;");
        error->setWordWrap(true);
        error->hide();
        layout->addWidget(error);
        auto* confirm = addDialogButtons(&dialog, layout, "Confirm and Save");
        confirm->setDefault(true);
        password->setFocus();
        bool checking = false;
        connect(confirm, &QPushButton::clicked, &dialog, [&] {
            if (checking) return;
            const QScopedValueRollback<bool> operation(checking, true);
            if (password->text().isEmpty()) {
                error->setText("Enter your password.");
            } else {
                const bool matched = verifyPassword(password->text().toStdString());
                password->clear();
                if (matched) {
                    dialog.accept();
                    return;
                }
                error->setText("Incorrect password. Try again.");
            }
            error->show();
            password->setFocus();
        });
        return dialog.exec() == QDialog::Accepted;
    }

    Grading::Worksheet& sheet() { return drafts.at(courseCode); }
    auto originalSheet() const { return worksheets.find({year, group, semester, courseCode}); }
    bool isAssessmentColumn(int column) const { return column >= 0 && size_t(column) < visibleAssessments.size(); }
    int selectedAssessment() const {
        const int column = table->currentColumn();
        return isAssessmentColumn(column) ? column : -1;
    }
    int resultStart() const { return int(visibleAssessments.size()) + int(hasAttendanceMeetings); }

    void showCourse() {
        courseCode = course->currentText().toStdString();
        const auto original = originalSheet();
        if (original == worksheets.end()) drafts.try_emplace(courseCode);
        else drafts.try_emplace(courseCode, original->second);
        refreshWeights();
        refreshGrid();
    }

    void refreshWeights() {
        const auto& w = sheet().criteria;
        QString text = QString("Quizzes %1%   ·   Exams %2%   ·   Performance Tasks %3%   ·   Attendance %4%")
            .arg(w.quizzes).arg(w.exams).arg(w.performance).arg(w.attendance);
        if (!sheet().pendingAttendance.empty()) text += "\nAttendance updated. Save Grades applies the change to report cards.";
        weightsLabel->setText(text);
    }

    void refreshGrid(int focusAssessment = -1) {
        const QSignalBlocker blocker(table);
        table->clear();
        const auto& current = sheet();
        visibleAssessments.clear();
        hasAttendanceMeetings = false;
        QStringList headers;
        for (size_t index = 0; index < current.assessments.size(); ++index) {
            const auto& item = current.assessments[index];
            if (item.period != period) continue;
            if (item.attendance) {
                hasAttendanceMeetings = true;
                continue;
            }
            visibleAssessments.push_back(index);
            const auto category = item.category == Grading::PerformanceTask ? QString("Performance Task")
                                                                            : Grading::categoryNames[item.category];
            const QString total = Grading::pointsText(item.total) + " pts";
            const QString details = item.name.compare(category, Qt::CaseInsensitive) == 0 ? total : category + " · " + total;
            headers << (item.name + "\n" + details);
        }
        if (hasAttendanceMeetings) headers << "Attendance Sheet\nTotal %";
        const auto& periodName = Grading::periodNames[period];
        headers << (periodName + "\nTotal %") << (periodName + "\nGrade");
        if (period == Grading::Finals) headers << "Subject\nTotal %" << "Subject\nGrade";
        table->setColumnCount(headers.size());
        table->setHorizontalHeaderLabels(headers);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        auto headerFont = table->horizontalHeader()->font();
        headerFont.setBold(true);
        const QFontMetrics metrics(headerFont);
        for (int column = 0; column < headers.size(); ++column) {
            auto* header = table->horizontalHeaderItem(column);
            header->setToolTip(headers[column]);
            int width = 100;
            for (const auto& line : headers[column].split('\n')) width = max(width, metrics.horizontalAdvance(line) + 28);
            table->setColumnWidth(column, min(440, width));
        }
        table->setRowCount(int(students.size()));
        for (int row = 0; row < table->rowCount(); ++row) {
            const auto& student = students[row];
            const auto name = studentLabel(student);
            auto* label = new QTableWidgetItem(name);
            label->setToolTip(name);
            table->setVerticalHeaderItem(row, label);
            for (size_t i = 0; i < visibleAssessments.size(); ++i) {
                const auto score = current.score(student.getId(), visibleAssessments[i]);
                auto* cell = new QTableWidgetItem(score ? Grading::pointsText(*score) : QString());
                cell->setTextAlignment(Qt::AlignCenter);
                table->setItem(row, int(i), cell);
            }
            if (hasAttendanceMeetings) {
                const auto percent = current.attendancePercentage(student.getId(), period);
                auto* cell = readOnlyItem(Grading::percentageText(percent));
                cell->setTextAlignment(Qt::AlignCenter);
                cell->setToolTip("Calculated from the meeting marks and points in the Attendance Sheet.");
                table->setItem(row, int(visibleAssessments.size()), cell);
            }
            for (int column = resultStart(); column < table->columnCount(); ++column) {
                auto* cell = readOnlyItem({});
                cell->setTextAlignment(Qt::AlignCenter);
                table->setItem(row, column, cell);
            }
            updateGrades(row);
        }
        if (focusAssessment >= 0) table->setCurrentCell(0, focusAssessment);
        updateControls();
    }

    void updateGrades(int row) {
        const auto& student = students[row];
        const auto invalid = invalidCells.lower_bound({row, 0});
        Grading::Percentages percentages;
        CourseGrade grade;
        if (invalid == invalidCells.end() || invalid->first != row) {
            const auto original = originalSheet();
            if (const auto result = sheet().calculatePercentages(student.getId())) {
                percentages = *result;
                grade = result->grades();
            } else if (!sheet().pendingAttendance.count(student.getId())
                       && (original == worksheets.end() || !original->second.hasStudentScores(student.getId()))) {
                grade = student.gradeFor(courseCode, semester);
            }
        }
        const int start = resultStart();
        table->item(row, start + PeriodPercentage)->setText(Grading::percentageText(percentages.periods[period]));
        table->item(row, start + PeriodGrade)->setText(fmtGwa(period == Grading::Midterm ? grade.midterm : grade.finalGrade));
        if (period == Grading::Finals) {
            table->item(row, start + SubjectPercentage)->setText(Grading::percentageText(percentages.subject));
            table->item(row, start + SubjectGrade)->setText(fmtGwa(grade.getSubjectGrade()));
        }
    }

    void updateScore(int row, int column) {
        if (!isAssessmentColumn(column)) return;
        const QSignalBlocker blocker(table);
        auto* cell = table->item(row, column);
        auto& current = sheet();
        const size_t index = visibleAssessments[column];
        const auto& item = current.assessments[index];
        const QString text = cell->text().trimmed();
        bool ok;
        const double points = text.toDouble(&ok);
        if (!text.isEmpty() && (!ok || !Grading::validScore(points, item.total))) {
            invalidCells.insert({row, column});
            cell->setForeground(QColor("#ff808b"));
        } else {
            invalidCells.erase({row, column});
            cell->setData(Qt::ForegroundRole, QVariant());
            const int id = students[row].getId();
            auto found = current.scores.try_emplace(id, current.assessments.size()).first;
            auto& scores = found->second;
            const auto previous = scores[index];
            scores[index] = text.isEmpty() ? nullopt : optional<double>(points);
            if (scores[index] != previous) changedCourses.insert(courseCode);
            if (!Grading::hasScores(scores)) current.scores.erase(found);
        }
        updateGrades(row);
        updateControls();
    }

    void updateControls() {
        const bool valid = invalidCells.empty();
        course->setEnabled(valid);
        periods->setEnabled(valid);
        editAssessment->setEnabled(selectedAssessment() >= 0 && valid);
        removeAssessment->setEnabled(selectedAssessment() >= 0 && valid);
        saveSheet->setEnabled(valid);
        if (valid) {
            scoreHelp->setText("A blank score is pending and 0 counts as zero. "
                               "Edit calculated attendance in the Attendance Sheet.");
        } else {
            scoreHelp->setText("Correct the highlighted scores or clear those cells. "
                               "Each score must be between zero and its assessment’s total.");
        }
    }

    void openAssessment(int column) {
        table->finishEditing();
        if (!invalidCells.empty()) return;
        auto& current = sheet();
        double highestScore = 0;
        const Grading::Assessment* existing = nullptr;
        size_t index = current.assessments.size();
        if (column >= 0) {
            index = visibleAssessments[column];
            existing = &current.assessments[index];
            for (const auto& row : current.scores)
                highestScore = max(highestScore, row.second[index].value_or(0));
        }
        AssessmentDialog dialog(period, existing, highestScore, this);
        if (dialog.exec() != QDialog::Accepted) return;
        if (column >= 0) current.assessments[index] = dialog.value();
        else {
            column = int(visibleAssessments.size());
            current.addAssessment(dialog.value());
        }
        changedCourses.insert(courseCode);
        refreshGrid(column);
    }
};

inline QString cardYear(int year) {
    return year > 0 ? QString("%1").arg(year, 2, 10, QChar('0')) : "Not set";
}

inline QString cardSection(const Student& student) {
    const QString section = QString::fromStdString(student.getSection());
    if (section.isEmpty()) return "Not set";
    const auto normalized = normalizeSection(section);
    return normalized.isEmpty() ? section : normalized;
}

using CardFields = vector<pair<QString, QString>>;

CardFields cardFields(const Student& student, int semester) {
    const QString group = student.getClassGroup();
    return {
        {"Student ID: " + QString::number(student.getId()), "Name: " + QString::fromStdString(student.getName())},
        {"Year: " + cardYear(student.getYear()), "Section: " + cardSection(student)},
        {"Program: " + (student.getProgram().empty() ? "Not set" : QString::fromStdString(student.getProgram())),
         "Semester: " + semesterText(semester)},
        {"Midterm GWA: " + fmtGwa(student.getMidtermGwa()), "Finals GWA: " + fmtGwa(student.getFinalsGwa())},
        {"Overall GWA: " + fmtGwa(student.getGwa()), "Class Group: " + (group.isEmpty() ? "Not set" : group)}
    };
}

QString cardFieldsHtml(const CardFields& fields) {
    QString html = "<table width=\"100%\" cellspacing=\"0\" cellpadding=\"6\">";
    for (const auto& [left, right] : fields) {
        html += "<tr><td width=\"50%\">" + left.toHtmlEscaped()
             + "</td><td width=\"50%\">" + right.toHtmlEscaped() + "</td></tr>";
    }
    return html + "</table>";
}

class ReportCardDialog : public QDialog {
    QString reportHtml;
    QString filename;

public:
    ReportCardDialog(const Student& student, const vector<MasterSubject>& catalog, UserRole viewer,
                     QWidget* parent = nullptr, int semester = 1)
        : QDialog(parent) {
        setWindowTitle("Official Student Report Card — " + semesterText(semester));
        resize(QSize(840, 640).boundedTo(QApplication::primaryScreen()->availableGeometry().size()));
        auto* layout = new QVBoxLayout(this);
        auto* report = new QTextEdit(this);
        report->setReadOnly(true);
        const auto fields = cardFields(student, semester);
        const QString status = "Academic Status: " + QString::fromStdString(student.academicSummary(catalog, semester).status(true));

        vector<array<QString, 5>> courses{{"Course Code", "Units", "Midterm", "Finals", "Subject Grade"}};
        for (const auto& subject : curriculumForYear(catalog, student.gradeYear())) {
            if (subject.semester != semester) continue;
            const auto& grade = student.gradeFor(subject.code, semester);
            if (grade.midterm == 0 && grade.finalGrade == 0 && grade.getSubjectGrade() == 0) continue;
            const auto text = gradeText(grade);
            courses.push_back({QString::fromStdString(subject.code), QString::number(subject.units),
                               text.midterm, text.finalGrade, text.subject});
        }

        const QString title = "Official Academic Report Card";
        reportHtml = "<h2 align=\"center\">" + title + "</h2>" + cardFieldsHtml(fields);

        if (courses.size() == 1) {
            reportHtml += "<p>No grades recorded for this semester.</p>";
        } else {
            reportHtml += "<p></p><table width=\"100%\" border=\"1\" cellspacing=\"0\" cellpadding=\"6\"><thead>";
            for (size_t i = 0; i < courses.size(); ++i) {
                reportHtml += "<tr>";
                for (size_t column = 0; column < courses[i].size(); ++column) {
                    const auto value = courses[i][column].toHtmlEscaped();
                    reportHtml += QString(column == 0 ? "<td align=\"left\">" : "<td align=\"center\">")
                        + (i == 0 ? "<b>" + value + "</b>" : value) + "</td>";
                }
                reportHtml += i == 0 ? "</tr></thead>" : "</tr>";
            }
            reportHtml += "</table>";
        }
        reportHtml += "<p><b>" + status.toHtmlEscaped() + "</b></p>";
        report->setHtml(reportHtml);

        auto* buttons = new QHBoxLayout;
        if (viewer != ROLE_STUDENT) {
            filename = QString("ReportCard_%1").arg(student.getId());
            if (student.getYear()) filename += "_Year" + cardYear(student.getYear());
            filename += QString("_Semester%1").arg(semester);
            auto* savePdf = makeButton("Save PDF", this, "#2ed573");
            buttons->addWidget(savePdf);
            connect(savePdf, &QPushButton::clicked, this, &ReportCardDialog::savePdf);
        }
        auto* close = makeButton("Close", this, "#33334d", "#fff");
#if defined(QT_PRINTSUPPORT_LIB) && !defined(Q_OS_ANDROID)
        auto* print = makeButton("Print", this, "#252538", "#fff");
        buttons->addWidget(print);
        connect(print, &QPushButton::clicked, this, [this] {
            QPrinter printer;
            QPrintDialog dialog(&printer, this);
            if (dialog.exec() == QDialog::Accepted) printTo(&printer);
        });
#endif
        buttons->addWidget(close);
        layout->addWidget(report);
        layout->addLayout(buttons);
        connect(close, &QPushButton::clicked, this, &QDialog::accept);
    }

private:
    void printTo(QPagedPaintDevice* device) const {
        QTextDocument document;
        document.setDefaultFont(QFont("Arial", 11));
        document.setHtml(reportHtml);
        document.print(device);
    }

    void savePdf() {
        const auto folder = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
        QString path = QFileDialog::getSaveFileName(this, "Save Report Card", QDir(folder).filePath(filename + ".pdf"), "PDF (*.pdf)");
        if (path.isEmpty()) return;
        if (!path.endsWith(".pdf", Qt::CaseInsensitive)) path += ".pdf";
        QSaveFile file(path);
        if (file.open(QIODevice::WriteOnly)) {
            {
                QPdfWriter writer(&file);
                writer.setTitle("Official Academic Report Card");
                writer.setPageSize(QPageSize(QPageSize::A4));
                printTo(&writer);
            }
            if (file.commit()) return;
        }
        QMessageBox::warning(this, "File Save Failed", file.errorString());
    }
};

class MainWindow : public QMainWindow {
private:
    UserRole currentRole;
    int currentStudentId;
    string currentProfUser;

    vector<Student> studentList;
    Grading::Worksheets worksheets, savedWorksheets;
    vector<MasterSubject> masterCatalog;
    map<string, ProfAccount> profAccounts;
    vector<TodoItem> todoList;
    string classAnnouncement;
    vector<ClassGroup> classGroups, savedClassGroups;
    QString activeClassGroup;
    vector<Student> savedStudents;
    vector<MasterSubject> savedCatalog;
    map<string, ProfAccount> savedProfessors;
    vector<TodoItem> savedTasks;
    string savedAnnouncement;

    const string filename = "students.txt", catalogFilename = "curriculum.txt", announcementFilename = "announcement.txt", profFilename = "professors.txt", headFilename = "head_admin.txt";
    string todoFilename;
    const string groupsFilename = "class_groups.txt";

    QStackedWidget* mainStack;
    QLineEdit* todoInput = nullptr;
    QLineEdit* rosterSearchInput = nullptr;
    QComboBox* classGroupCombo = nullptr;
    QComboBox* studentYearCombo = nullptr;
    int activeStudentYear = 1;
    QComboBox* staffYearCombo = nullptr;
    int activeStaffYear = 1;
    QComboBox *semesterCombo = nullptr, *todoSemesterCombo = nullptr, *todoCourseCombo = nullptr, *todoSortCombo = nullptr;
    QDateEdit* todoDueDateInput;
    QTimeEdit* todoDueTimeInput;
    int activeSemester = 1;
    QTableWidget *tableWidget = nullptr, *teacherTableWidget = nullptr, *studentGradesTable = nullptr;
    QLabel *statsLabel, *teacherStatsLabel, *announcementBanner, *studentCardInfo, *studentCardRank, *studentCardStatus;
    QTableWidget* todoListWidget;
    QComboBox* todoPriorityCombo;
    QTimer* reminderTimer = nullptr;
    QSystemTrayIcon* reminderTray = nullptr;
    QFrame* reminderBanner;
    QLabel* reminderMessage;
    QStringList reminderAlerts;

public:
    MainWindow(UserRole role, int studentId = -1, const string& profUser = "", QWidget *parent = nullptr)
        : QMainWindow(parent), currentRole(role), currentStudentId(studentId), currentProfUser(profUser) {

        setWindowTitle(QString("Student Management System · Version %1").arg(QCoreApplication::applicationVersion()));
        resize(QSize(1280, 800).boundedTo(QApplication::primaryScreen()->availableGeometry().size()));
        todoFilename = Storage::taskFilename(currentRole, currentStudentId, currentProfUser);

        if (!FileIO::loadCatalog(catalogFilename, masterCatalog) || !FileIO::loadStudents(filename, studentList, worksheets)
            || (currentRole != ROLE_STUDENT && !FileIO::loadProfessors(profFilename, profAccounts))
            || (currentRole != ROLE_STUDENT && !FileIO::loadClassGroups(groupsFilename, classGroups))
            || !FileIO::loadTasks(todoFilename, todoList) || !loadAnnouncement()) throw runtime_error(Storage::lastError.toStdString());
        syncClassGroups(); savedClassGroups = classGroups;
        recalculateGrades();
        savedStudents = studentList; savedWorksheets = worksheets; savedCatalog = masterCatalog;
        if (currentRole != ROLE_STUDENT) savedProfessors = profAccounts;
        const auto now = QDateTime::currentDateTime();
        for (auto& task : todoList) task.alertsReached = Reminders::elapsedAlerts(task.deadline(), now);
        savedTasks = todoList; savedAnnouncement = classAnnouncement;
        setupUI(); applyGlobalDarkTheme();
#ifdef V3_TABLET_UI
        Tablet::prepareMain(this);
#endif
        refreshTeacherTable(); refreshTable(); refreshTodoList();
        startReminderScheduler();
    }

private:
    void recalculateGrades() { for (auto& student : studentList) student.recalculateGWA(masterCatalog, activeSemester); }

    void syncClassGroups() {
        set<QString> known; for (const auto& group : classGroups) known.insert(group.code());
        for (const auto& student : studentList) if (!student.getClassGroup().isEmpty() && known.insert(student.getClassGroup()).second)
            classGroups.push_back({student.getProgram(),student.getYear(),student.getSection()});
        sort(classGroups.begin(),classGroups.end(),[](const ClassGroup& a,const ClassGroup& b) { return a.code()<b.code(); });
    }
    void refreshClassGroups(const QString& preferred = QString()) {
        if (!classGroupCombo) return;
        syncClassGroups(); QSignalBlocker block(classGroupCombo);
        const QString choice = preferred.isEmpty() ? activeClassGroup : preferred;
        if (!preferred.isEmpty()) {
            for (const auto& group : classGroups) if (group.code() == preferred && group.year <= 4) {
                activeStaffYear = group.year;
                if (staffYearCombo) {
                    QSignalBlocker yearBlock(staffYearCombo);
                    staffYearCombo->setCurrentIndex(staffYearCombo->findData(activeStaffYear));
                }
                break;
            }
        }
        classGroupCombo->clear();
        for (const auto& group : classGroups) if (group.year == activeStaffYear)
            classGroupCombo->addItem(group.code(),group.code());
        if (any_of(studentList.begin(),studentList.end(),[this](const Student& student) {
            return student.getClassGroup().isEmpty() && student.gradeYear() == activeStaffYear;
        }))
            classGroupCombo->addItem("Needs class assignment", "__legacy__");
        if (classGroupCombo->count()==0) classGroupCombo->addItem("Create a class group",QString());
        int index = classGroupCombo->findData(choice); classGroupCombo->setCurrentIndex(index>=0 ? index : 0);
        activeClassGroup = classGroupCombo->currentData().toString();
    }
    bool inSelectedClass(const Student& student) const {
        if (student.gradeYear() != activeStaffYear) return false;
        return activeClassGroup == "__legacy__" ? student.getClassGroup().isEmpty()
            : !activeClassGroup.isEmpty() && student.getClassGroup()==activeClassGroup;
    }
    bool saveClassGroups() {
        if (FileIO::saveClassGroups(groupsFilename,classGroups)) { savedClassGroups=classGroups; return true; }
        classGroups=savedClassGroups; refreshClassGroups(); return Storage::report(this);
    }
    int selectedClassYear() const { return activeStaffYear; }
    bool ensureClassGroup(const ClassGroup& group) {
        if (group.code().isEmpty()) return false;
        if (any_of(classGroups.begin(),classGroups.end(),[&](const ClassGroup& existing) { return existing.code()==group.code(); })) return true;
        if (group.year > 4) return false;
        classGroups.push_back(group); return saveClassGroups();
    }
    void openClassGroupDialog() {
        if (currentRole==ROLE_STUDENT) return;
        ClassGroupDialog dialog(this);
        if (dialog.exec()!=QDialog::Accepted || !ensureClassGroup(dialog.group())) return;
        refreshClassGroups(dialog.group().code()); if (rosterSearchInput) rosterSearchInput->clear(); refreshTable();
    }

    void setupUI() {
        QWidget* centralWidget = new QWidget(this); setCentralWidget(centralWidget);
        QHBoxLayout* rootLayout = new QHBoxLayout(centralWidget); rootLayout->setContentsMargins(0, 0, 0, 0); rootLayout->setSpacing(0);

        string displayUser = "Staff";
        if (currentRole == ROLE_HEAD) displayUser = "Head Admin";
        else if (currentRole == ROLE_PROFESSOR) displayUser = currentProfUser;
        else if (currentRole == ROLE_STUDENT) {
            for (const auto& s : studentList) if (s.getId() == currentStudentId) { displayUser = s.getName(); break; }
        }

        QFrame* sidebar = new QFrame(this); sidebar->setObjectName("desktopSidebar"); sidebar->setFixedWidth(320); sidebar->setStyleSheet("background-color: #1a1a24; border-right: 1px solid #2a2a3c;");
        QVBoxLayout* sidebarLayout = new QVBoxLayout(sidebar); sidebarLayout->setContentsMargins(15, 20, 15, 20); sidebarLayout->setSpacing(10);

        QLabel* appTitle = new QLabel(QString("Welcome,\n%1!").arg(QString::fromStdString(displayUser).toHtmlEscaped()), sidebar);
        appTitle->setStyleSheet("font-size: 22px; font-weight: bold; color: #00d2ff;"); appTitle->setWordWrap(true); sidebarLayout->addWidget(appTitle);

        QString roleText = (currentRole == ROLE_HEAD) ? "Role: Head Admin" : ((currentRole == ROLE_PROFESSOR) ? "Role: Professor" : "Role: Student (" + QString::number(currentStudentId) + ")");
        QLabel* roleBadge = new QLabel(roleText, sidebar); roleBadge->setStyleSheet("color: #aaa; font-size: 16px; margin-bottom: 15px;");
        sidebarLayout->addWidget(roleBadge);
        if (currentRole == ROLE_STUDENT) {
            for (const auto& student : studentList) if (student.getId() == currentStudentId) {
                activeStudentYear = min(4, student.gradeYear()); break;
            }
            sidebarLayout->addWidget(new QLabel("Year Level", sidebar));
            studentYearCombo = new QComboBox(sidebar); studentYearCombo->setObjectName("studentGradeYearSelector");
            studentYearCombo->addItem("1st Year", 1); studentYearCombo->addItem("2nd Year", 2);
            studentYearCombo->addItem("3rd Year", 3); studentYearCombo->addItem("4th Year", 4);
            studentYearCombo->setCurrentIndex(activeStudentYear - 1); sidebarLayout->addWidget(studentYearCombo);
            connect(studentYearCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] {
                activeStudentYear = studentYearCombo->currentData().toInt(); refreshTable();
            });
        } else {
            for (const auto& group : classGroups) if (group.year >= 1 && group.year <= 4) {
                activeStaffYear = group.year; break;
            }
            sidebarLayout->addWidget(new QLabel("Year Level", sidebar));
            staffYearCombo = makeYearCombo(sidebar, activeStaffYear);
            staffYearCombo->setObjectName("staffGradeYearSelector");
            sidebarLayout->addWidget(staffYearCombo);
            connect(staffYearCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] {
                activeStaffYear = staffYearCombo->currentData().toInt();
                refreshClassGroups();
                if (rosterSearchInput) rosterSearchInput->clear();
                refreshTable();
            });
        }
        sidebarLayout->addWidget(new QLabel("Academic Semester", sidebar));
        semesterCombo = makeSemesterCombo(sidebar); semesterCombo->setObjectName("semesterSelector");
        sidebarLayout->addWidget(semesterCombo);
        connect(semesterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] {
            activeSemester = semesterCombo->currentData().toInt();
            recalculateGrades(); refreshTable();
        });

        QPushButton *btnTeacherRoster = nullptr, *btnStudentRoster = nullptr;
        QPushButton* btnTodo = new QPushButton("Reminder", sidebar);
        auto* btnLogout = makeButton("Logout", sidebar, "#ff4757", "#fff", 10);
        styleBtn(btnTodo, "#252538", "#fff", 10);

        if (currentRole == ROLE_HEAD) {
            btnTeacherRoster = new QPushButton("Teacher Roster", sidebar); styleBtn(btnTeacherRoster, "#252538", "#00d2ff", 10); sidebarLayout->addWidget(btnTeacherRoster);
            btnStudentRoster = new QPushButton("Student Roster", sidebar); styleBtn(btnStudentRoster, "#252538", "#70a1ff", 10); sidebarLayout->addWidget(btnStudentRoster);

            auto* btnCurriculum = makeButton("Curriculum Manager", sidebar, "#252538", "#fff", 10); sidebarLayout->addWidget(btnCurriculum);
            auto* btnHeadPass = makeButton("Change Head Password", sidebar, "#252538", "#a55eea", 10); sidebarLayout->addWidget(btnHeadPass);

            connect(btnCurriculum, &QPushButton::clicked, this, &MainWindow::openCatalogDialog);
            connect(btnHeadPass, &QPushButton::clicked, this, &MainWindow::handleChangeHeadPassword);
        } else if (currentRole == ROLE_PROFESSOR) {
            btnStudentRoster = new QPushButton("Student Roster", sidebar); styleBtn(btnStudentRoster, "#252538", "#00d2ff", 10); sidebarLayout->addWidget(btnStudentRoster);

            auto* btnGrades = makeButton("Open Grading Sheet", sidebar, "#252538", "#a55eea", 10); sidebarLayout->addWidget(btnGrades);
            auto* btnAttendance = makeButton("Attendance Sheet", sidebar, "#252538", "#00d2ff", 10);
            btnAttendance->setObjectName("openAttendanceSheet"); sidebarLayout->addWidget(btnAttendance);
            auto* btnReport = makeButton("Generate Report Card", sidebar, "#252538", "#ffa801", 10); sidebarLayout->addWidget(btnReport);
            auto* btnResetStudentPass = makeButton("Reset Student Password", sidebar, "#252538", "#e1b12c", 10); sidebarLayout->addWidget(btnResetStudentPass);
            auto* btnProfPass = makeButton("Change My Password", sidebar, "#252538", "#70a1ff", 10); sidebarLayout->addWidget(btnProfPass);
            auto* btnExportCsv = makeButton("Export Class Roster (.csv)", sidebar, "#252538", "#2ed573", 10); sidebarLayout->addWidget(btnExportCsv);

            connect(btnGrades, &QPushButton::clicked, this, [this] { openClassSheet(false); });
            connect(btnAttendance, &QPushButton::clicked, this, [this] { openClassSheet(true); });
            connect(btnReport, &QPushButton::clicked, this, &MainWindow::generateReportCard);
            connect(btnResetStudentPass, &QPushButton::clicked, this, &MainWindow::handleResetStudentPassword);
            connect(btnProfPass, &QPushButton::clicked, this, &MainWindow::handleChangeProfPassword);
            connect(btnExportCsv, &QPushButton::clicked, this, &MainWindow::handleExportCSV);
        } else if (currentRole == ROLE_STUDENT) {
            auto* viewGrades = makeButton("View Grades", sidebar, "#252538", "#fff", 10);
            viewGrades->setObjectName("studentViewGradesButton"); sidebarLayout->addWidget(viewGrades);
            connect(viewGrades, &QPushButton::clicked, this, [this] { mainStack->setCurrentIndex(1); refreshTable(); });
            auto* btnReport = makeButton("Generate Official Report Card", sidebar, "#252538", "#ffa801", 10); sidebarLayout->addWidget(btnReport);
            connect(btnReport, &QPushButton::clicked, this, &MainWindow::generateStudentOwnReportCard);
        }

        sidebarLayout->addWidget(btnTodo); sidebarLayout->addStretch();

        mainStack = new QStackedWidget(this); mainStack->setObjectName("dashboardPages");

        if (currentRole == ROLE_HEAD) {
            QWidget* pageTeacher = new QWidget(this); QVBoxLayout* teacherLayout = new QVBoxLayout(pageTeacher); teacherLayout->setContentsMargins(15, 15, 15, 15);
            QLabel* teacherTitle = new QLabel("Teacher Management Dashboard", pageTeacher); teacherTitle->setStyleSheet("font-size: 26px; font-weight: bold; color: #00d2ff;");
            teacherTitle->setAlignment(Qt::AlignCenter); teacherTitle->setWordWrap(true); teacherLayout->addWidget(teacherTitle);

            QHBoxLayout* teacherToolbar = new QHBoxLayout();
            auto* addProfBtn = makeButton("Add Professor Account", pageTeacher, "#00d2ff");
            auto* changeProfPassBtn = makeButton("Change Professor Password", pageTeacher, "#2e86de", "#fff");
            auto* delProfBtn = makeButton("Delete Selected Teacher", pageTeacher, "#ff4757", "#fff");
            teacherToolbar->addWidget(addProfBtn); teacherToolbar->addWidget(changeProfPassBtn); teacherToolbar->addWidget(delProfBtn);
            teacherLayout->addLayout(teacherToolbar);

            QHBoxLayout* teacherSearchLayout = new QHBoxLayout();
            QLabel* tSearchLabel = new QLabel("Filter:", pageTeacher); auto* teacherSearchInput = new QLineEdit(pageTeacher); teacherSearchInput->setPlaceholderText("Search Teacher Username...");
            teacherSearchLayout->addWidget(tSearchLabel); teacherSearchLayout->addWidget(teacherSearchInput); teacherLayout->addLayout(teacherSearchLayout);

            teacherTableWidget = new QTableWidget(pageTeacher);
            prepareTable(teacherTableWidget, {"Username", "First Login Pending", "Security Question Set"}, true);
            teacherTableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
            teacherLayout->addWidget(teacherTableWidget);

            teacherStatsLabel = new QLabel(pageTeacher); teacherStatsLabel->setStyleSheet("font-weight: bold; color: #aaa;"); teacherLayout->addWidget(teacherStatsLabel);

            connect(addProfBtn, &QPushButton::clicked, this, &MainWindow::openAddProfDialog);
            connect(changeProfPassBtn, &QPushButton::clicked, this, &MainWindow::handleChangeSelectedProfPassword);
            connect(delProfBtn, &QPushButton::clicked, this, &MainWindow::handleDeleteProf);
            connect(teacherSearchInput, &QLineEdit::textChanged, [this](const QString& text){ refreshTeacherTable(text); });

            mainStack->addWidget(pageTeacher);

        } else mainStack->addWidget(new QWidget(this));

        QWidget* pageRoster = new QWidget(this); QVBoxLayout* rosterLayout = new QVBoxLayout(pageRoster); rosterLayout->setContentsMargins(15, 15, 15, 15);
        QLabel* pageTitle = new QLabel((currentRole == ROLE_HEAD || currentRole == ROLE_PROFESSOR) ? "Student Management Dashboard" : "My Academic Profile", pageRoster);
        pageTitle->setStyleSheet("font-size: 26px; font-weight: bold; color: #00d2ff;"); pageTitle->setAlignment(Qt::AlignCenter); pageTitle->setWordWrap(true); rosterLayout->addWidget(pageTitle);

        QFrame* noticeFrame = new QFrame(pageRoster); noticeFrame->setStyleSheet("background-color: #1e1e2d; border: 1px solid #70a1ff; border-radius: 6px; padding: 6px;");
        QHBoxLayout* noticeLayout = new QHBoxLayout(noticeFrame);
        announcementBanner = new QLabel(noticeFrame); announcementBanner->setTextFormat(Qt::PlainText); announcementBanner->setWordWrap(true); announcementBanner->setStyleSheet("font-size: 17px; color: #70a1ff; font-weight: bold;"); noticeLayout->addWidget(announcementBanner, 1);

        if (currentRole == ROLE_HEAD || currentRole == ROLE_PROFESSOR) {
            auto* editNoticeBtn = makeButton("Post Notice", noticeFrame, "#70a1ff", "#000", 4); noticeLayout->addWidget(editNoticeBtn);
            connect(editNoticeBtn, &QPushButton::clicked, this, &MainWindow::handleEditAnnouncement);
        }
        rosterLayout->addWidget(noticeFrame);

        if (currentRole == ROLE_HEAD || currentRole == ROLE_PROFESSOR) {
            auto* groupRow = new QHBoxLayout;
            groupRow->addWidget(new QLabel("Class Group:",pageRoster));
            classGroupCombo = new QComboBox(pageRoster); classGroupCombo->setObjectName("classGroupSelector"); groupRow->addWidget(classGroupCombo,1);
            auto* createGroup = makeButton("Create Class Group",pageRoster,"#252538","#00d2ff",8); groupRow->addWidget(createGroup);
            rosterLayout->addLayout(groupRow); refreshClassGroups();
            connect(createGroup,&QPushButton::clicked,this,&MainWindow::openClassGroupDialog);
            connect(classGroupCombo,QOverload<int>::of(&QComboBox::currentIndexChanged),this,[this] {
                activeClassGroup=classGroupCombo->currentData().toString();
                if (rosterSearchInput) rosterSearchInput->clear(); if (tableWidget) refreshTable();
            });
            QHBoxLayout* toolbar1 = new QHBoxLayout();
            auto* addBtn = makeButton("Add Student", pageRoster, "#00d2ff");
            auto* editBtn = makeButton("Edit Selected", pageRoster, "#2e86de", "#fff");
            auto* deleteBtn = makeButton("Delete Selected", pageRoster, "#ff4757", "#fff");
            auto* sortBtn = makeButton("Sort by GWA", pageRoster, "#2ed573");
            toolbar1->addWidget(addBtn); toolbar1->addWidget(editBtn); toolbar1->addWidget(deleteBtn); toolbar1->addWidget(sortBtn);
            rosterLayout->addLayout(toolbar1);

            QHBoxLayout* searchLayout = new QHBoxLayout();
            QLabel* searchLabel = new QLabel("Filter:", pageRoster); auto* searchInput = new QLineEdit(pageRoster); rosterSearchInput=searchInput; searchInput->setPlaceholderText("Search this class by student ID or name...");
            searchLayout->addWidget(searchLabel); searchLayout->addWidget(searchInput, 1);
            if (currentRole == ROLE_HEAD) {
                auto* resetStudentPassword = makeButton("Reset Student Password", pageRoster, "#252538", "#e1b12c", 8);
                searchLayout->addWidget(resetStudentPassword);
                connect(resetStudentPassword, &QPushButton::clicked, this, &MainWindow::handleResetStudentPassword);
            }
            rosterLayout->addLayout(searchLayout);

            tableWidget = new QTableWidget(pageRoster);
            prepareTable(tableWidget, {"Student ID", "Full Name", "Class Group", "Calculated GWA"}, true);
            tableWidget->horizontalHeader()->setStretchLastSection(false);
            tableWidget->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
            tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
            rosterLayout->addWidget(tableWidget);

            statsLabel = new QLabel(pageRoster); statsLabel->setStyleSheet("font-weight: bold; color: #aaa;"); rosterLayout->addWidget(statsLabel);
            statsLabel->setWordWrap(true);

            connect(addBtn, &QPushButton::clicked, this, &MainWindow::openAddDialog);
            connect(editBtn, &QPushButton::clicked, this, &MainWindow::openEditDialog);
            connect(deleteBtn, &QPushButton::clicked, this, &MainWindow::handleDelete);
            connect(sortBtn, &QPushButton::clicked, this, &MainWindow::handleSort);
            connect(searchInput, &QLineEdit::textChanged, this, &MainWindow::refreshTable);
        } else {

            QFrame* studentProfileCard = new QFrame(pageRoster); studentProfileCard->setStyleSheet("background-color: #1e1e2d; border: 1px solid #2a2a3c; border-radius: 8px; padding: 8px;");
            QVBoxLayout* cardLayout = new QVBoxLayout(studentProfileCard);
            studentCardInfo = new QLabel(studentProfileCard); studentCardInfo->setTextFormat(Qt::RichText); studentCardInfo->setWordWrap(true); studentCardInfo->setStyleSheet("font-size: 18px; color: #fff;");
            studentCardRank = new QLabel(studentProfileCard); studentCardRank->setStyleSheet("font-size: 17px; font-weight: bold; color: #00d2ff;"); studentCardRank->setAlignment(Qt::AlignCenter);
            studentCardStatus = new QLabel(studentProfileCard); studentCardStatus->setStyleSheet("font-size: 17px; font-weight: bold; color: #2ed573;"); studentCardStatus->setAlignment(Qt::AlignCenter);
            cardLayout->addWidget(studentCardInfo); cardLayout->addWidget(studentCardRank); cardLayout->addWidget(studentCardStatus);
            rosterLayout->addWidget(studentProfileCard);

            QLabel* courseGradesLabel = new QLabel("Enrolled Courses & Earned Grades", pageRoster);
            courseGradesLabel->setStyleSheet("font-size: 19px; font-weight: bold; color: #00d2ff; margin-top: 4px;"); courseGradesLabel->setAlignment(Qt::AlignCenter);
            rosterLayout->addWidget(courseGradesLabel);

            studentGradesTable = new QTableWidget(pageRoster);
            prepareTable(studentGradesTable, {"Course Code", "Units", "Midterm Grade", "Final Grade", "Subject Grade"}, true);
            rosterLayout->addWidget(studentGradesTable, 1);
        }

        mainStack->addWidget(pageRoster);

        const bool studentTasks = currentRole==ROLE_STUDENT;
        QWidget* pageTodo = new QWidget(this); QVBoxLayout* todoLayout = new QVBoxLayout(pageTodo);
        todoLayout->setContentsMargins(12,12,12,12); todoLayout->setSpacing(6);
#ifndef V3_TABLET_UI
        pageTodo->setStyleSheet(QStringLiteral(R"(
            QWidget { font-size: 15px; }
            QLineEdit, QComboBox, QDateEdit, QTimeEdit { padding: 6px; min-height: 30px; }
            QPushButton { min-height: 32px; }
            QHeaderView::section { padding: 6px; font-size: 15px; }
        )"));
#endif
        auto* todoTitle = new QLabel("Reminder",pageTodo); todoTitle->setAlignment(Qt::AlignCenter); todoTitle->setWordWrap(true);
        todoTitle->setStyleSheet("font-size: 21px; font-weight: bold; color: #00d2ff; margin-bottom: 10px;"); todoLayout->addWidget(todoTitle);
        auto* todoForm = new QGridLayout; todoForm->setHorizontalSpacing(10); todoForm->setVerticalSpacing(6);
        todoForm->setColumnStretch(1,1); todoForm->setColumnStretch(3,1);
        auto addField = [&](const QString& label,QWidget* input,int row,int column) {
            todoForm->addWidget(new QLabel(label,pageTodo),row,column); todoForm->addWidget(input,row,column+1); input->setMinimumHeight(44);
        };
        todoInput = new QLineEdit(pageTodo); todoInput->setObjectName("todoDescription");
        todoInput->setPlaceholderText(studentTasks ? "Enter assignment or study task..."
            : currentRole==ROLE_HEAD ? "e.g. Schedule a department meeting" : "e.g. Prepare lesson materials");
        addField("Reminder",todoInput,0,0);
        todoPriorityCombo = new QComboBox(pageTodo); todoPriorityCombo->addItems({"🔴 High","🟡 Medium","🟢 Low"}); todoPriorityCombo->setCurrentIndex(1);
        addField("Priority",todoPriorityCombo,0,2);
        if (studentTasks) {
            todoSemesterCombo = new QComboBox(pageTodo); todoSemesterCombo->setObjectName("todoSemester");
            todoSemesterCombo->addItem("Select semester first",0); todoSemesterCombo->addItem("1st Semester",1); todoSemesterCombo->addItem("2nd Semester",2);
            todoCourseCombo = new QComboBox(pageTodo); todoCourseCombo->setObjectName("todoCourse");
            addField("Select Semester:",todoSemesterCombo,1,0); addField("Select Course:",todoCourseCombo,1,2);
        }
        const auto defaultDeadline = QDateTime::currentDateTime().addSecs(3600);
        todoDueDateInput = new QDateEdit(defaultDeadline.date(),pageTodo); todoDueDateInput->setObjectName("todoDueDate");
        todoDueDateInput->setCalendarPopup(true); todoDueDateInput->setDisplayFormat("MMM d, yyyy");
        todoDueTimeInput = new QTimeEdit(QTime(defaultDeadline.time().hour(), defaultDeadline.time().minute()), pageTodo);
        todoDueTimeInput->setObjectName("reminderDueTime"); todoDueTimeInput->setDisplayFormat("h:mm AP");
        const int dateRow = studentTasks ? 2 : 1;
        addField("Due Date",todoDueDateInput,dateRow,0); addField("Due Time",todoDueTimeInput,dateRow,2); todoLayout->addLayout(todoForm);
        auto* addTodoBtn = makeButton("Add Reminder",pageTodo,"#2ed573","#000",6);
        auto* actions = new QHBoxLayout; actions->setSpacing(10); actions->addWidget(addTodoBtn);
        actions->addWidget(new QLabel("Arrange by:",pageTodo)); todoSortCombo = new QComboBox(pageTodo); todoSortCombo->setObjectName("todoSort");
        todoSortCombo->addItem("Due date and time"); if (studentTasks) todoSortCombo->addItem("Course");
        todoSortCombo->addItems({"Priority","Date added"}); actions->addWidget(todoSortCombo,1);
        auto* viewAlerts = makeButton("View Alerts", pageTodo, "#252538", "#00d2ff", 6);
        actions->addWidget(viewAlerts); todoLayout->addLayout(actions);
        todoListWidget = new QTableWidget(pageTodo); todoListWidget->setObjectName("todoTable");
        prepareTable(todoListWidget,studentTasks ? QStringList{"Reminder","Course","Due Date and Time","Priority"} : QStringList{"Reminder","Due Date and Time","Priority"},true);
        todoListWidget->setSelectionBehavior(QAbstractItemView::SelectRows); todoListWidget->setSelectionMode(QAbstractItemView::SingleSelection);
        todoListWidget->horizontalHeader()->setStretchLastSection(false); todoListWidget->horizontalHeader()->setSectionResizeMode(0,QHeaderView::Stretch);
        for (int column=1;column<todoListWidget->columnCount();++column) todoListWidget->horizontalHeader()->setSectionResizeMode(column,QHeaderView::ResizeToContents);
        todoListWidget->setMinimumHeight(160); todoLayout->addWidget(todoListWidget,1);
        auto* reminderActions = new QHBoxLayout;
        auto* changeSchedule = makeButton("Change Due Date and Time", pageTodo, "#252538", "#00d2ff", 6);
        auto* delTodoBtn = makeButton("Remove Selected Reminder",pageTodo,"#ff4757","#fff",6);
        reminderActions->addWidget(changeSchedule); reminderActions->addWidget(delTodoBtn);
        todoLayout->addLayout(reminderActions);
        connect(addTodoBtn,&QPushButton::clicked,this,&MainWindow::handleAddTodo); connect(todoInput,&QLineEdit::returnPressed,this,&MainWindow::handleAddTodo);
        connect(delTodoBtn,&QPushButton::clicked,this,&MainWindow::handleDeleteTodo);
        connect(changeSchedule, &QPushButton::clicked, this, &MainWindow::handleChangeReminderSchedule);
        connect(viewAlerts, &QPushButton::clicked, this, &MainWindow::showReminderAlerts);
        connect(todoSortCombo,QOverload<int>::of(&QComboBox::currentIndexChanged),this,[this] { refreshTodoList(); });
        if (studentTasks) connect(todoSemesterCombo,QOverload<int>::of(&QComboBox::currentIndexChanged),this,[this] { refreshTodoCourseChoices(); });
        refreshTodoCourseChoices(); mainStack->addWidget(pageTodo);

        auto* sidebarScroll = new QScrollArea(centralWidget);
        sidebarScroll->setObjectName("sidebarScroll"); sidebarScroll->setFrameShape(QFrame::NoFrame);
        sidebarScroll->setWidgetResizable(true); sidebarScroll->setFixedWidth(320);
        sidebarScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        sidebar->setMinimumWidth(0); sidebar->setMaximumWidth(QWIDGETSIZE_MAX); sidebarScroll->setWidget(sidebar);
        auto* navigationPanel = new QWidget(centralWidget); navigationPanel->setObjectName("navigationPanel"); navigationPanel->setFixedWidth(320);
        auto* navigationLayout = new QVBoxLayout(navigationPanel); navigationLayout->setContentsMargins(0,0,0,0); navigationLayout->setSpacing(0);
        navigationLayout->addWidget(sidebarScroll,1);
        auto* footer = new QWidget(navigationPanel); footer->setStyleSheet("background-color: #1a1a24;");
        auto* footerLayout = new QHBoxLayout(footer); footerLayout->setContentsMargins(12,12,12,12); footerLayout->setSpacing(6);
        auto* team = makeButton("Meet the Team",footer,"#252538","#00d2ff",8); team->setObjectName("meetTeamButton");
        footerLayout->addWidget(team,1); footerLayout->addWidget(btnLogout,1); navigationLayout->addWidget(footer);
        connect(team,&QPushButton::clicked,this,[this] { MeetTeamDialog dialog(this); dialog.exec(); });
        reminderBanner = new QFrame(centralWidget);
        reminderBanner->setObjectName("reminderBanner");
        reminderBanner->setStyleSheet("QFrame#reminderBanner { background-color: #1e1e2d; border-bottom: 1px solid #00d2ff; }");
        auto* bannerLayout = new QHBoxLayout(reminderBanner);
        reminderMessage = new QLabel(reminderBanner);
        reminderMessage->setTextFormat(Qt::PlainText);
        reminderMessage->setWordWrap(true);
        bannerLayout->addWidget(reminderMessage, 1);
        auto* bannerAlerts = makeButton("View Alerts", reminderBanner, "#252538", "#00d2ff", 6);
        bannerLayout->addWidget(bannerAlerts);
        connect(bannerAlerts, &QPushButton::clicked, this, &MainWindow::showReminderAlerts);
        reminderBanner->hide();
        auto* content = new QVBoxLayout;
        content->setSpacing(0);
        content->addWidget(reminderBanner);
        content->addWidget(mainStack, 1);
        rootLayout->addWidget(navigationPanel); rootLayout->addLayout(content, 1);

        int defaultPageIndex = (currentRole == ROLE_HEAD) ? 0 : 1;
        mainStack->setCurrentIndex(defaultPageIndex);

        if (btnTeacherRoster) connect(btnTeacherRoster, &QPushButton::clicked, [this]() { mainStack->setCurrentIndex(0); });
        if (btnStudentRoster) connect(btnStudentRoster, &QPushButton::clicked, [this]() { mainStack->setCurrentIndex(1); });
        connect(btnTodo, &QPushButton::clicked, this, [this] { refreshTodoList(); mainStack->setCurrentIndex(2); });
        connect(btnLogout, &QPushButton::clicked, this, &MainWindow::handleLogout);

        refreshAnnouncementDisplay();
    }

    void refreshAnnouncementDisplay() {
        announcementBanner->setText(classAnnouncement.empty() ? "Notice Board: No active announcements from the department." : "Notice Board: " + QString::fromStdString(classAnnouncement));
    }

    void refreshTeacherTable(const QString& filter = "") {
        if (currentRole != ROLE_HEAD) return;
        teacherTableWidget->setRowCount(0); int row = 0;
        for (const auto& pair : profAccounts) {
            QString user = QString::fromStdString(pair.first);
            if (!filter.isEmpty() && !user.contains(filter, Qt::CaseInsensitive)) continue;

            teacherTableWidget->insertRow(row);
            teacherTableWidget->setItem(row, 0, new QTableWidgetItem(user));
            teacherTableWidget->setItem(row, 1, new QTableWidgetItem(pair.second.firstLogin ? "Yes (Temp Pass)" : "No (Configured)"));
            teacherTableWidget->setItem(row, 2, new QTableWidgetItem(QString::fromStdString(pair.second.secQuestion)));
            row++;
        }
        teacherStatsLabel->setText(QString("Total Registered Professors: %1").arg(profAccounts.size()));
    }

    void refreshTable(const QString& filter = "") {
        if (currentRole == ROLE_HEAD || currentRole == ROLE_PROFESSOR) {
            const QString query = filter.isEmpty() && rosterSearchInput ? rosterSearchInput->text() : filter;
            tableWidget->setRowCount(0); int row = 0;
            for (auto& s : studentList) {
                QString idStr = QString::number(s.getId()), nameStr = QString::fromStdString(s.getName());
                if (!inSelectedClass(s) || (!query.isEmpty() && !idStr.contains(query,Qt::CaseInsensitive) && !nameStr.contains(query,Qt::CaseInsensitive))) continue;

                tableWidget->insertRow(row);
                tableWidget->setItem(row, 0, new QTableWidgetItem(idStr));
                tableWidget->setItem(row, 1, new QTableWidgetItem(nameStr));
                tableWidget->setItem(row,2,new QTableWidgetItem(s.getClassGroup().isEmpty() ? "Needs class assignment" : s.getClassGroup()));
                tableWidget->setItem(row,3,new QTableWidgetItem(fmtGwa(s.getGwa())));
                row++;
            }
            const auto selectedCatalog = curriculumForYear(masterCatalog, selectedClassYear());
            int subjects = count_if(selectedCatalog.begin(), selectedCatalog.end(), [this](const MasterSubject& subject) { return subject.semester == activeSemester; });
            statsLabel->setText(QString("Class: %1 | Students: %2 | %3 | Subjects: %4").arg(classGroupCombo->currentText()).arg(row).arg(semesterText(activeSemester)).arg(subjects));
        } else {

            QString ownGroup; for (const auto& student : studentList) if (student.getId()==currentStudentId) { ownGroup=student.getClassGroup(); break; }
            vector<const Student*> gradedList; for (const auto& s : studentList)
                if (s.gradeYear()==activeStudentYear && s.getGwa()>0 && s.getClassGroup()==ownGroup) gradedList.push_back(&s);
            sort(gradedList.begin(), gradedList.end(), [](const Student* a, const Student* b){ return a->getGwa() < b->getGwa(); });

            for (auto& s : studentList) if (s.getId() == currentStudentId) {
                const auto& yearCatalog = s.catalogForYear(activeStudentYear, masterCatalog);
                const Student viewed = s.forAcademicYear(activeStudentYear, masterCatalog, activeSemester);
                const auto summary = viewed.academicSummary(yearCatalog, activeSemester);
                QString statusStr = "Academic Status: " + QString::fromStdString(summary.status(true));
                QString statusColor = !summary.recorded ? "#aaa" : summary.failures > 3 ? "#ff4757" : summary.failures ? "#ffa801" : "#2ed573";

                int rankPos = -1;
                for (size_t i = 0; i < gradedList.size(); ++i) if (gradedList[i]->getId() == s.getId()) { rankPos = i + 1; break; }
                QString rankText = (rankPos > 0 && !gradedList.empty()) ? QString("Class Rank: #%1 out of %2 (Top %3%)")
                    .arg(rankPos).arg(gradedList.size()).arg(QString::number((double)rankPos / gradedList.size() * 100.0, 'f', 1)) : "Class Rank: N/A";

                studentCardInfo->setText(cardFieldsHtml(cardFields(viewed, activeSemester)));
                studentCardRank->setText(rankText); studentCardStatus->setText(statusStr);
                studentCardStatus->setStyleSheet(QString("font-size: 17px; font-weight: bold; color: %1;").arg(statusColor));

                studentGradesTable->setRowCount(0); int r = 0;
                for (const auto& sub : yearCatalog) {
                    if (sub.semester != activeSemester) continue;
                    studentGradesTable->insertRow(r);
                    studentGradesTable->setItem(r, 0, new QTableWidgetItem(QString::fromStdString(sub.code)));
                    studentGradesTable->setItem(r, 1, new QTableWidgetItem(QString::number(sub.units)));
                    const auto text = gradeText(viewed.gradeFor(sub.code, activeSemester));
                    studentGradesTable->setItem(r, 2, new QTableWidgetItem(text.midterm));
                    studentGradesTable->setItem(r, 3, new QTableWidgetItem(text.finalGrade));
                    studentGradesTable->setItem(r, 4, new QTableWidgetItem(text.subject)); r++;
                }
                break;
            }
        }
    }

    void handleEditAnnouncement() {
        if (currentRole == ROLE_STUDENT) return;
        EditAnnouncementDialog dialog(classAnnouncement, this);
        if (dialog.exec() == QDialog::Accepted) {
            classAnnouncement = dialog.getAnnouncement(); if (!saveAnnouncement()) return; refreshAnnouncementDisplay();
            QMessageBox::information(this, "Success", "Class announcement posted successfully!");
        }
    }

    void handleExportCSV() {
        if (currentRole == ROLE_STUDENT) return;
        if (none_of(studentList.begin(),studentList.end(),[this](const Student& student) { return inSelectedClass(student); })) { QMessageBox::warning(this,"Export Error","No students in the selected class."); return; }
        string exportFilename = "Class_" + (activeClassGroup=="__legacy__" ? string("Needs_assignment") : activeClassGroup.toStdString()) + "_Semester" + to_string(activeSemester) + ".csv"; stringstream outFile;

        outFile << "Student ID,Full Name,Program,Year,Section,Class Group,Semester,Midterm GWA,Finals GWA,Overall GWA,Academic Status,Subjects Recorded\n";
        for (auto& s : studentList) {
            if (!inSelectedClass(s)) continue;
            const auto summary = s.academicSummary(masterCatalog, activeSemester);
            const string status = summary.status();
            outFile << s.getId() << "," << Storage::csv(s.getName()) << "," << Storage::csv(s.getProgram()) << "," << (s.getYear() ? to_string(s.getYear()) : "") << ","
                    << Storage::csv(s.getSection()) << "," << Storage::csv(s.getClassGroup().toStdString()) << "," << activeSemester << "," << fmtGwa(s.getMidtermGwa()).toStdString() << ","
                    << fmtGwa(s.getFinalsGwa()).toStdString() << "," << fmtGwa(s.getGwa()).toStdString() << ","
                    << status << "," << summary.recorded << "\n";
        }
        if (!Storage::exportFile(exportFilename, QByteArray::fromStdString(outFile.str()))) { Storage::report(this); return; }
        QMessageBox::information(this, "Export Success", QString("Selected class roster exported to:\n%1").arg(QString::fromStdString(exportFilename)));
    }

    void openAddProfDialog() {
        if (currentRole != ROLE_HEAD) return;
        AddProfDialog dialog(this);
        if (dialog.exec() == QDialog::Accepted) {
            string u = dialog.getUsername(), p = dialog.getPassword();
            if (profAccounts.find(u) != profAccounts.end() || u == "Head") { QMessageBox::warning(this, "Duplicate", "Account exists!"); return; }

            profAccounts[u] = {p, true};
            if (!saveProfessors()) return; refreshTeacherTable();
            QMessageBox::information(this, "Success", QString("New professor account '%1' created!").arg(QString::fromStdString(u)));
        }
    }

    void handleChangeSelectedProfPassword() {
        if (currentRole != ROLE_HEAD) return;
        int r = teacherTableWidget->currentRow();
        if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a teacher row from the table first."); return; }

        string user = teacherTableWidget->item(r, 0)->text().toStdString();
        AccountPasswordDialog dialog(user, "Change Password", this);
        if (dialog.exec() == QDialog::Accepted) {
            profAccounts.at(user).password = Security::hash(dialog.getNewPassword());
            if (!saveProfessors()) return;
            refreshTeacherTable();
            QMessageBox::information(this, "Password Changed", QString("Password changed for professor '%1'.").arg(QString::fromStdString(user)));
        }
    }

    void handleDeleteProf() {
        if (currentRole != ROLE_HEAD) return;
        int r = teacherTableWidget->currentRow();
        if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a teacher row to delete."); return; }

        string user = teacherTableWidget->item(r, 0)->text().toStdString();
        if (QMessageBox::question(this, "Confirm Delete", QString("Delete Professor account '%1'?").arg(QString::fromStdString(user))) == QMessageBox::Yes) {
            profAccounts.erase(user);
            if (!saveProfessors()) return; refreshTeacherTable();
        }
    }

    void handleChangeHeadPassword() {
        if (currentRole != ROLE_HEAD) return;
        HeadAccount account;
        if (!FileIO::loadHead(headFilename, account)) { Storage::report(this); return; }
        SetupSecurityDialog dialog(this, "Change Head Admin Security Credentials");
        if (dialog.exec() != QDialog::Accepted) return;
        account = {Security::hash(dialog.getPassword()), dialog.getQuestion(), Security::hash(Security::answerText(dialog.getAnswer())), false, true};
        if (!FileIO::saveHead(headFilename, account)) { Storage::report(this); return; }
        QMessageBox::information(this, "Success", "Head Admin security credentials saved.");
    }

    void handleChangeProfPassword() {
        if (currentRole != ROLE_PROFESSOR) return;
        auto found = profAccounts.find(currentProfUser);
        if (found == profAccounts.end()) return;
        SetupSecurityDialog dialog(this, "Change Professor Security Credentials");
        if (dialog.exec() != QDialog::Accepted) return;
        found->second = ProfAccount(dialog.getPassword(), false, dialog.getQuestion(), dialog.getAnswer());
        if (!saveProfessors()) return;
        QMessageBox::information(this, "Success", "Your password and security settings were saved.");
    }

    void handleResetStudentPassword() {
        if (currentRole == ROLE_STUDENT) return;
        int r = tableWidget->currentRow(); if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a student row first."); return; }
        int id = tableWidget->item(r, 0)->text().toInt(); string name = tableWidget->item(r, 1)->text().toStdString();
        AccountPasswordDialog dialog(name, "Reset Password", this);
        if (dialog.exec() == QDialog::Accepted) {
            for (auto& s : studentList) if (s.getId() == id) { s.setPassword(dialog.getNewPassword()); s.setFirstLogin(true); break; }
            if (!saveStudents()) return;
            QMessageBox::information(this, "Password Reset", QString("Password for Student ID %1 (%2) has been reset!").arg(id).arg(QString::fromStdString(name)));
        }
    }

    void openAddDialog() {
        if (currentRole == ROLE_STUDENT) return;
        syncClassGroups();
        if (classGroups.empty()) {
            QMessageBox::information(this, "Class Group Required", "Create a class group on the roster before adding a student."); return;
        }
        ClassGroup selected;
        for (const auto& group : classGroups) if (group.code()==activeClassGroup) { selected=group; break; }
        StudentFormDialog dialog(this,false,0,"",selected.year,QString::fromStdString(selected.section),QString::fromStdString(selected.program),classGroups);
        if (dialog.exec() == QDialog::Accepted) {
            int id = dialog.getId(); string name = dialog.getName();
            for (const auto& s : studentList) if (s.getId() == id) { QMessageBox::critical(this, "Duplicate ID", "Student ID exists!"); return; }

            if (!ensureClassGroup({dialog.getProgram(),dialog.getYear(),dialog.getSection()})) return;
            string temporaryPassword = Security::temporaryPassword().toStdString();
            studentList.push_back(Student(id, name, 0.0, temporaryPassword, true));
            studentList.back().setClassGroup(dialog.getYear(),dialog.getProgram(),dialog.getSection());
            if (!saveStudents()) return; refreshClassGroups(dialog.getGroup()); if (rosterSearchInput) rosterSearchInput->clear(); refreshTable();
            QMessageBox::information(this, "Registered", QString("Student registered!\nTemporary Password: %1").arg(QString::fromStdString(temporaryPassword)));
        }
    }

    void openEditDialog() {
        if (currentRole == ROLE_STUDENT) return;
        int r = tableWidget->currentRow(); if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a student row first."); return; }
        int id = tableWidget->item(r, 0)->text().toInt(); QString name = tableWidget->item(r, 1)->text();
        auto selected = find_if(studentList.begin(), studentList.end(), [id](const Student& student) { return student.getId() == id; });
        if (selected == studentList.end()) return;
        StudentFormDialog dialog(this,true,id,name,selected->getYear(),QString::fromStdString(selected->getSection()),QString::fromStdString(selected->getProgram()),classGroups);
        if (dialog.exec() == QDialog::Accepted) {
            if (!ensureClassGroup({dialog.getProgram(),dialog.getYear(),dialog.getSection()})) return;
            for (auto& s : studentList) if (s.getId()==id) {
                const QString previousGroup = s.getClassGroup();
                const int previousYear = s.gradeYear();
                s.changeGradeYear(dialog.getYear(), masterCatalog);
                s.setName(dialog.getName()); s.setClassGroup(dialog.getYear(),dialog.getProgram(),dialog.getSection());
                if (previousGroup != s.getClassGroup() || previousYear != s.gradeYear()) {
                    for (const auto& entry : worksheets) {
                        const auto& [year, group, semester, code] = entry.first;
                        if (year == s.gradeYear() && group == s.getClassGroup()
                            && entry.second.hasStudentScores(id) && !entry.second.pendingAttendance.count(id))
                            s.setCourseGrade(code, entry.second.calculate(id), semester);
                    }
                }
                s.recalculateGWA(masterCatalog, activeSemester); break;
            }
            if (!saveStudents()) return; refreshClassGroups(dialog.getGroup()); if (rosterSearchInput) rosterSearchInput->clear(); refreshTable();
        }
    }

    void openCatalogDialog() {
        if (currentRole != ROLE_HEAD) return;
        auto edited = masterCatalog; MasterSubjectDialog dialog(edited, this, activeSemester, selectedClassYear());
        if (dialog.exec() != QDialog::Accepted) return;
        masterCatalog = std::move(edited); recalculateGrades(); if (!saveCatalog()) return; refreshTable(); refreshTodoCourseChoices(true);
    }

    void openClassSheet(bool attendance) {
        if (currentRole != ROLE_PROFESSOR) return;
        const auto account = profAccounts.find(currentProfUser);
        if (account == profAccounts.end()) {
            QMessageBox::warning(this, "Sign-in Required", "Your account could not be found. Sign in again to save grades.");
            return;
        }
        const auto selectedCatalog = curriculumForYear(masterCatalog, selectedClassYear());
        if (none_of(selectedCatalog.begin(), selectedCatalog.end(), [this](const MasterSubject& subject) { return subject.semester == activeSemester; })) {
            QMessageBox::warning(this, "Curriculum Empty", "Add subjects for " + semesterText(activeSemester) + " first."); return;
        }
        vector<Student> roster;
        copy_if(studentList.begin(), studentList.end(), back_inserter(roster),
                [this](const Student& student) { return inSelectedClass(student); });
        if (roster.empty()) {
            QMessageBox::warning(this, "Class Roster Empty", "Add students to the selected class first."); return;
        }
        if (attendance) {
            AttendanceSheetDialog dialog(std::move(roster), selectedCatalog, worksheets, selectedClassYear(),
                                        activeClassGroup, activeSemester, this,
                                        [this](const auto& drafts, const auto& changes) {
                for (const auto& code : changes)
                    worksheets[{selectedClassYear(), activeClassGroup, activeSemester, code}] = drafts.at(code);
                return saveStudents();
            });
            dialog.exec();
            return;
        }
        GradeSheetDialog dialog(std::move(roster), selectedCatalog, worksheets, selectedClassYear(),
                                activeClassGroup, activeSemester, this,
                                [account](const string& password) { return Security::verify(password, account->second.password); },
                                [this](const auto& drafts, const auto& changedCourses) {
            for (const auto& code : changedCourses) {
                const auto& edited = drafts.at(code);
                auto& original = worksheets[{selectedClassYear(), activeClassGroup, activeSemester, code}];
                for (auto& student : studentList) {
                    if (!inSelectedClass(student)) continue;
                    const int id = student.getId();
                    if (edited.hasStudentScores(id)) student.setCourseGrade(code, edited.calculate(id), activeSemester);
                    else if (original.hasStudentScores(id) || original.pendingAttendance.count(id))
                        student.removeGrade(code, activeSemester);
                }
                original = edited;
                original.pendingAttendance.clear();
            }
            recalculateGrades();
            if (!saveStudents()) return false;
            refreshTable();
            return true;
        });
        dialog.exec();
    }

    void generateReportCard() {
        if (currentRole == ROLE_STUDENT) return;
        int r = tableWidget->currentRow(); if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a student row first."); return; }
        int id = tableWidget->item(r, 0)->text().toInt();
        for (const auto& s : studentList) if (s.getId() == id) { ReportCardDialog dialog(s, masterCatalog, currentRole, this, activeSemester); dialog.exec(); break; }
    }

    void generateStudentOwnReportCard() {
        for (const auto& s : studentList) if (s.getId() == currentStudentId) {
            const auto catalog = s.catalogForYear(activeStudentYear, masterCatalog);
            const auto viewed = s.forAcademicYear(activeStudentYear, masterCatalog, activeSemester);
            ReportCardDialog dialog(viewed, catalog, currentRole, this, activeSemester);
            dialog.exec();
            break;
        }
    }

    void handleDelete() {
        if (currentRole == ROLE_STUDENT) return;
        int r = tableWidget->currentRow(); if (r < 0) { QMessageBox::warning(this, "Selection Required", "Select a student row to delete."); return; }
        int id = tableWidget->item(r, 0)->text().toInt();
        if (QMessageBox::question(this, "Confirm Delete", QString("Delete Student ID %1?").arg(id)) == QMessageBox::Yes) {
            studentList.erase(remove_if(studentList.begin(), studentList.end(), [id](const Student& s){ return s.getId() == id; }), studentList.end());
            for (auto& sheet : worksheets) sheet.second.removeStudent(id);
            if (!saveStudents()) return; refreshTable();
        }
    }

    void handleSort() {
        if (currentRole == ROLE_STUDENT) return;
        sort(studentList.begin(), studentList.end(), [](const Student& a, const Student& b){                                                                                    if (a.getGwa() <= 0) return false; if (b.getGwa() <= 0) return true; return a.getGwa() < b.getGwa();
        });
        refreshTable();
    }

    void refreshTodoCourseChoices(bool preserveSelection = false) {
        if (currentRole!=ROLE_STUDENT) return;
        const QString previous = preserveSelection ? todoCourseCombo->currentData().toString() : QString();
        const int semester = todoSemesterCombo->currentData().toInt();
        QSignalBlocker blocker(todoCourseCombo); todoCourseCombo->clear();
        todoCourseCombo->addItem(semester == 0 ? "Select a semester first" : "Select course", "");
        int year = 1; for (const auto& student : studentList) if (student.getId() == currentStudentId) { year = student.gradeYear(); break; }
        for (const auto& subject : curriculumForYear(masterCatalog, year)) {
            if (subject.semester != semester) continue;
            const QString code = QString::fromStdString(subject.code);
            todoCourseCombo->addItem(code, code);
        }
        if (semester != 0 && todoCourseCombo->count() == 1)
            todoCourseCombo->setItemText(0, "No subjects in this semester");
        todoCourseCombo->setEnabled(semester != 0 && todoCourseCombo->count() > 1);
        const int index = todoCourseCombo->findData(previous);
        todoCourseCombo->setCurrentIndex(index < 0 ? 0 : index);
    }

    void handleAddTodo() {
        const string task=todoInput->text().trimmed().toStdString();
        if (task.empty()) { todoInput->setFocus(); return; }
        string course; int semester=0;
        if (currentRole==ROLE_STUDENT) {
            semester=todoSemesterCombo->currentData().toInt(); course=todoCourseCombo->currentData().toString().toStdString();
            if (semester<1 || semester>2) {
                QMessageBox::warning(this,"Semester Required","Choose 1st Semester or 2nd Semester first."); todoSemesterCombo->setFocus(); return;
            }
            if (course.empty()) {
                QMessageBox::warning(this,"Course Required","Choose a course from the selected semester."); todoCourseCombo->setFocus(); return;
            }
        }
        TodoItem reminder{task, todoPriorityCombo->currentText().toStdString(), course,
                          todoDueDateInput->date(), semester, todoDueTimeInput->time()};
        const auto due = reminder.deadline();
        if (!due.isValid()) {
            QMessageBox::warning(this, "Invalid Due Time", "Choose a valid date and time.");
            return;
        }
        reminder.alertsReached = Reminders::elapsedAlerts(due, QDateTime::currentDateTime());
        todoList.push_back(std::move(reminder));
        if (!saveTodoList()) return; todoInput->clear(); refreshTodoList(); todoInput->setFocus();
    }

    int selectedReminderIndex() const {
        const int row = todoListWidget->currentRow();
        if (row < 0 || !todoListWidget->item(row, 0)) return -1;
        const int index = todoListWidget->item(row, 0)->data(Qt::UserRole).toInt();
        return index >= 0 && index < int(todoList.size()) ? index : -1;
    }

    void handleChangeReminderSchedule() {
        const int index = selectedReminderIndex();
        if (index < 0) {
            QMessageBox::warning(this, "Selection Required", "Select a reminder to change its due date and time.");
            return;
        }
        const auto& reminder = todoList[index];
        const auto nextHour = QDateTime::currentDateTime().addSecs(3600);
        QDialog dialog(this);
        dialog.setWindowTitle("Change Due Date and Time");
        auto* layout = new QVBoxLayout(&dialog);
        auto* form = new QFormLayout;
        auto* date = new QDateEdit(reminder.dueDate.isValid() ? reminder.dueDate : nextHour.date(), &dialog);
        date->setCalendarPopup(true);
        date->setDisplayFormat("MMM d, yyyy");
        auto* time = new QTimeEdit(reminder.dueTime.isValid() ? reminder.dueTime : QTime(nextHour.time().hour(), nextHour.time().minute()), &dialog);
        time->setDisplayFormat("h:mm AP");
        form->addRow("Due Date", date);
        form->addRow("Due Time", time);
        layout->addLayout(form);
        auto* save = addDialogButtons(&dialog, layout, "Save Time");
        connect(save, &QPushButton::clicked, &dialog, [&] {
            auto updated = todoList[index];
            updated.dueDate = date->date();
            updated.dueTime = time->time();
            if (!updated.deadline().isValid()) {
                QMessageBox::warning(&dialog, "Invalid Due Time", "Choose a valid date and time.");
                return;
            }
            if (updated.dueDate != todoList[index].dueDate || updated.dueTime != todoList[index].dueTime) {
                updated.alertsReached = Reminders::elapsedAlerts(updated.deadline(), QDateTime::currentDateTime());
                todoList[index] = std::move(updated);
                if (!saveTodoList()) return;
                refreshTodoList();
            }
            dialog.accept();
        });
        dialog.exec();
    }

    void handleDeleteTodo() {
        const int index = selectedReminderIndex();
        if (index < 0) return;
        todoList.erase(todoList.begin() + index); if (!saveTodoList()) return; refreshTodoList();
    }

    void startReminderScheduler() {
        reminderTimer = new QTimer(this);
        reminderTimer->setSingleShot(true);
        reminderTimer->setTimerType(Qt::PreciseTimer);
        connect(reminderTimer, &QTimer::timeout, this, &MainWindow::checkReminderAlerts);
        if (QSystemTrayIcon::isSystemTrayAvailable() && QSystemTrayIcon::supportsMessages()) {
            const auto icon = windowIcon().isNull() ? style()->standardIcon(QStyle::SP_MessageBoxInformation) : windowIcon();
            reminderTray = new QSystemTrayIcon(icon, this);
            reminderTray->setToolTip("Student Management Dashboard");
            connect(reminderTray, &QSystemTrayIcon::messageClicked, this, [this] {
                setWindowState(windowState() & ~Qt::WindowMinimized);
                show(); raise(); activateWindow();
                showReminderAlerts();
            });
            reminderTray->show();
        }
        checkReminderAlerts();
    }

    void checkReminderAlerts() {
        const auto now = QDateTime::currentDateTime();
        QDateTime nextAlert;
        QStringList alerts;
        bool newlyDue = false;
        for (size_t index = 0; index < todoList.size(); ++index) {
            auto& item = todoList[index];
            const auto due = item.deadline();
            if (!due.isValid()) continue;
            const int reached = Reminders::elapsedAlerts(due, now);
            if (reached > item.alertsReached) {
                item.alertsReached = reached;
                savedTasks[index].alertsReached = reached;
                const auto minutes = (now.msecsTo(due) + 59999) / 60000;
                const QString timing = due <= now ? "Reminder due" : minutes == 1 ? "Due in 1 minute"
                    : QString("Due in %1 minutes").arg(minutes);
                alerts << QString("%1 · %2\n%3 · %4")
                    .arg(timing, QString::fromStdString(item.task), due.toString("MMM d, yyyy h:mm AP"),
                         QString::fromStdString(item.priority));
                newlyDue |= due <= now;
            }
            if (item.alertsReached < int(Reminders::alertMinutes.size())) {
                const auto upcoming = Reminders::alertTime(due, item.alertsReached);
                if (!nextAlert.isValid() || upcoming < nextAlert) nextAlert = upcoming;
            }
        }
        if (nextAlert.isValid()) reminderTimer->start(int(clamp<qint64>(QDateTime::currentDateTime().msecsTo(nextAlert), 1, 60000)));
        else reminderTimer->stop();
        if (!alerts.isEmpty()) {
            for (const auto& alert : alerts) reminderAlerts.prepend(alert);
            QString summary = alerts.first();
            if (alerts.size() > 1) summary += QString("\n%1 more. Open View Alerts to see them.").arg(alerts.size() - 1);
            reminderMessage->setText(summary);
            reminderBanner->show();
            if (reminderTray) reminderTray->showMessage("Reminder", summary);
        }
        if (newlyDue && mainStack->currentIndex() == 2) refreshTodoList();
    }

    void showReminderAlerts() {
        QDialog dialog(this);
        dialog.setWindowTitle("Reminder Alerts");
        dialog.resize(QSize(650, 430).boundedTo(screen()->availableGeometry().size()));
        auto* layout = new QVBoxLayout(&dialog);
        auto* history = new QTextEdit(&dialog);
        history->setReadOnly(true);
        history->setPlainText(reminderAlerts.isEmpty() ? QString("No alerts yet.") : reminderAlerts.join("\n\n"));
        layout->addWidget(history, 1);
        auto* close = makeButton("Close", &dialog, "#33334d", "#fff");
        layout->addWidget(close);
        connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
        reminderBanner->hide();
        dialog.exec();
    }

    void refreshTodoList() {
        vector<int> order; for (int index=0;index<int(todoList.size());++index) order.push_back(index);
        auto priorityRank=[](const string& priority) { return priority.find("High")!=string::npos ? 0 : priority.find("Low")!=string::npos ? 2 : 1; };
        const bool studentTasks=currentRole==ROLE_STUDENT;
        const auto now = QDateTime::currentDateTime();
        const int selected = selectedReminderIndex();
        int sorting=todoSortCombo->currentIndex(); if (!studentTasks && sorting>0) ++sorting;
        stable_sort(order.begin(),order.end(),[&](int left,int right) {
            const auto& a=todoList[left]; const auto& b=todoList[right];
            if (sorting==0) {
                if (a.dueDate.isValid()!=b.dueDate.isValid()) return a.dueDate.isValid();
                if (a.dueDate!=b.dueDate) return a.dueDate<b.dueDate;
                if (a.dueTime.isValid() != b.dueTime.isValid()) return a.dueTime.isValid();
                if (a.dueTime != b.dueTime) return a.dueTime < b.dueTime;
                return priorityRank(a.priority)<priorityRank(b.priority);
            }
            if (sorting==1) { const int comparison=QString::fromStdString(a.course).compare(QString::fromStdString(b.course),Qt::CaseInsensitive); return comparison ? comparison<0 : a.semester<b.semester; }
            if (sorting==2) return priorityRank(a.priority)<priorityRank(b.priority);
            return left<right;
        });
        todoListWidget->setRowCount(0);
        for (int index : order) {
            const auto& task=todoList[index]; const int row=todoListWidget->rowCount(); todoListWidget->insertRow(row);
            auto* description=readOnlyItem(QString::fromStdString(task.task)); description->setData(Qt::UserRole,index); description->setToolTip(description->text()); todoListWidget->setItem(row,0,description);
            if (studentTasks) todoListWidget->setItem(row,1,readOnlyItem(task.course.empty() ? "General" : QString::fromStdString(task.course)+"\n"+semesterText(task.semester)));
            const auto due = task.deadline();
            const bool overdue = due.isValid() ? due <= now : task.dueDate.isValid() && task.dueDate < now.date();
            QString dateText = "No due date";
            if (task.dueDate.isValid()) {
                dateText = task.dueDate.toString("MMM d, yyyy") + "\n"
                    + (due.isValid() ? task.dueTime.toString("h:mm AP") : task.dueTime.isValid() ? "Adjust due time" : "No time set");
                if (overdue) dateText += " · Overdue";
            }
            auto* date = readOnlyItem(dateText);
            if (overdue) date->setForeground(QColor("#ff6b81")); todoListWidget->setItem(row,studentTasks ? 2 : 1,date);
            auto* priority=readOnlyItem(QString::fromStdString(task.priority)); priority->setForeground(QColor(priorityRank(task.priority)==0 ? "#ff6b81" : priorityRank(task.priority)==2 ? "#2ed573" : "#ffa801"));
            todoListWidget->setItem(row,studentTasks ? 3 : 2,priority);
            if (index == selected) todoListWidget->selectRow(row);
        }
        todoListWidget->resizeRowsToContents(); for (int row=0;row<todoListWidget->rowCount();++row) todoListWidget->setRowHeight(row,qMax(56,todoListWidget->rowHeight(row)));
    }

    void handleLogout() {
    Storage::revisions.clear(); 
    QMessageBox::information(this, "Logout", "Logged out successfully."); qApp->exit(1000); }

    bool saveCatalog() {
        if (FileIO::saveCatalog(catalogFilename, masterCatalog)) { savedCatalog = masterCatalog; return true; }
        masterCatalog = savedCatalog; recalculateGrades(); refreshTable(); return Storage::report(this);
    }
    bool saveStudents() {
        if (FileIO::saveStudents(filename, studentList, worksheets)) {
            savedStudents = studentList; savedWorksheets = worksheets; return true;
        }
        studentList = savedStudents; worksheets = savedWorksheets;
        recalculateGrades(); refreshTable(); return Storage::report(this);
    }
    bool saveProfessors() {
        if (FileIO::saveProfessors(profFilename, profAccounts)) { savedProfessors = profAccounts; return true; }
        profAccounts = savedProfessors; refreshTeacherTable(); return Storage::report(this);
    }

    bool saveAnnouncement() {
        if (Storage::write(announcementFilename, QByteArray::fromStdString(classAnnouncement), &classAnnouncement)) { savedAnnouncement = classAnnouncement; return true; }
        classAnnouncement = savedAnnouncement; refreshAnnouncementDisplay(); return Storage::report(this);
    }
    bool loadAnnouncement() {
        QByteArray data; if (!Storage::read(announcementFilename, data, &classAnnouncement, true)) return false;
        classAnnouncement = data.toStdString(); return true;
    }

    bool saveTodoList() {
        if (FileIO::saveTasks(todoFilename, todoList)) {
            savedTasks = todoList;
            checkReminderAlerts();
            return true;
        }
        todoList = savedTasks; refreshTodoList(); return Storage::report(this);
    }
};

int runApplication(int argc, char *argv[]) {
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    QApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QApplication::setAttribute(Qt::AA_UseHighDpiPixmaps);
#endif
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    StartupTrace::note("Startup: Qt application created.");
    QCoreApplication::setApplicationName("StudentManagementV3");
    QApplication::setApplicationDisplayName("Student Management Dashboard");
    QCoreApplication::setApplicationVersion(APP_VERSION);
    QCoreApplication::setOrganizationName("StudentManagement");
#ifdef Q_OS_ANDROID
    const QString dataFolder = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!QDir().mkpath(dataFolder) || !QDir::setCurrent(dataFolder)) {
        QMessageBox::critical(nullptr, "Storage Error", "Cannot prepare the application data folder."); return 1;
    }
#elif defined(Q_OS_WIN)
    if (!QDir::setCurrent(QCoreApplication::applicationDirPath())) {
        QMessageBox::critical(nullptr, "Storage Error", "Cannot open the application folder."); return 1;
    }
#endif
    StartupTrace::note("Startup: application data folder ready.");
    applyGlobalDarkTheme();
#ifdef V3_TABLET_UI
    Tablet::Dialogs tabletDialogs; app.installEventFilter(&tabletDialogs);
#endif
    QLockFile instanceLock(QDir::current().absoluteFilePath("student_management.lock"));
    if (!instanceLock.tryLock(0)) { QMessageBox::warning(nullptr, "App Already Open", "Close the other copy before opening this database."); return 1; }
    bool fresh = !QFileInfo::exists("students.txt") && !QFileInfo::exists("professors.txt") && !QFileInfo::exists("head_admin.txt");
    vector<Student> roster; map<string, ProfAccount> professors; vector<MasterSubject> catalog; HeadAccount head;
    Grading::Worksheets worksheets;
    if (!FileIO::loadStudents("students.txt", roster, worksheets, fresh) || !FileIO::loadProfessors("professors.txt", professors, fresh)
        || !FileIO::loadCatalog("curriculum.txt", catalog, fresh) || !FileIO::loadHead("head_admin.txt", head, fresh)) { Storage::report(); return 1; }
    StartupTrace::note("Startup: databases loaded and validated.");
    if (fresh) {
        StartupTrace::note("Setup: opening Head account form.");
        SetupSecurityDialog dialog(nullptr, "Create Head Admin Account");
        if (dialog.exec() != QDialog::Accepted) return 0;
        StartupTrace::note("Setup: hashing Head password.");
        head.password = Security::hash(dialog.getPassword());
        StartupTrace::note("Setup: hashing recovery answer.");
        head.question = dialog.getQuestion();
        head.answer = Security::hash(Security::answerText(dialog.getAnswer()));
        head.firstLogin = false; head.recoveryConfigured = true;
        StartupTrace::note("Setup: Head credentials prepared.");
    }
    auto migrate = [](const string& filename, auto& records, auto save) {
        StartupTrace::note(filename.c_str());
        return !Storage::needsMigration(filename, &records) || save(filename, records);
    };
    const auto saveRoster = [&worksheets](const string& filename, const vector<Student>& students) {
        return FileIO::saveStudents(filename, students, worksheets);
    };
    if (!migrate("students.txt", roster, saveRoster) || !migrate("professors.txt", professors, FileIO::saveProfessors)
        || !migrate("curriculum.txt", catalog, FileIO::saveCatalog) || !migrate("head_admin.txt", head, FileIO::saveHead)) { Storage::report(); return 1; }
    StartupTrace::note("Startup: all database files saved.");
    while (true) {
        try {
            app.setQuitOnLastWindowClosed(false);
            StartupTrace::note("Startup: opening login dialog.");
            LoginDialog loginDlg(roster, worksheets);
            if (loginDlg.exec() != QDialog::Accepted) break;
            StartupTrace::note("Login: accepted; opening dashboard.");
            MainWindow window(loginDlg.getRole(), loginDlg.getStudentId(), loginDlg.getProfUser());
            app.setQuitOnLastWindowClosed(true);
#ifdef Q_OS_ANDROID
            window.showMaximized();
#else
            window.show();
#endif
            if (app.exec() != 1000) break;
            if (!FileIO::loadStudents("students.txt", roster, worksheets)) { Storage::report(); return 1; }
        } catch (const exception& error) {
            QMessageBox::critical(nullptr, "Cannot Open Database", QString::fromUtf8(error.what())); return 1;
        }
    }
    return 0;
}

int main(int argc, char *argv[]) {
    StartupTrace::start();
    try {
        const int result = runApplication(argc, argv);
        StartupTrace::note(result == 0 ? "Application ended normally." : "Application ended with a startup error.");
        return result;
    } catch (const std::exception& error) {
        StartupTrace::note("Startup failed with a C++ exception.");
#ifdef Q_OS_WIN
        const QString message = QString::fromUtf8(error.what());
        MessageBoxW(nullptr, reinterpret_cast<const wchar_t*>(message.utf16()), L"Cannot Start Application", MB_OK | MB_ICONERROR);
#endif
        return 1;
    } catch (...) {
        StartupTrace::note("Startup failed with an unknown exception.");
#ifdef Q_OS_WIN
        MessageBoxW(nullptr, L"An unexpected startup error occurred. Please check startup-diagnostic.log beside the EXE.", L"Cannot Start Application", MB_OK | MB_ICONERROR);
#endif
        return 1;
    }
}
