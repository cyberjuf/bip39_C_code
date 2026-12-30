#include <wx/wx.h>
#include <wx/aboutdlg.h>
#include <wx/bmpbndl.h>
#include <wx/clipbrd.h>
#include <wx/display.h>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/notebook.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <openssl/crypto.h>
#include <qrencode.h>
#include <string>
#include <vector>

#include "bip39_core.h"

namespace
{

    constexpr const char* kMitLicenseText =
        "MIT License\n"
        "\n"
        "Copyright (c) 2026 cyberjuf\n"
        "\n"
        "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
        "of this software and associated documentation files (the \"Software\"), to deal\n"
        "in the Software without restriction, including without limitation the rights\n"
        "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
        "copies of the Software, and to permit persons to whom the Software is\n"
        "furnished to do so, subject to the following conditions:\n"
        "\n"
        "The above copyright notice and this permission notice shall be included in all\n"
        "copies or substantial portions of the Software.\n"
        "\n"
        "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
        "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
        "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
        "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
        "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
        "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
        "SOFTWARE.";

    enum MenuId
    {
        ID_OPEN_ENTROPY = wxID_HIGHEST + 1,
        ID_OPEN_MNEMONIC,
        ID_SAVE_ENTROPY,
        ID_SAVE_MNEMONIC,
    };

    enum ControlId
    {
        ID_QR_COPY = wxID_HIGHEST + 20,
        ID_MESSAGE_INPUT,
        ID_CLEAR_MESSAGE,
        ID_GENERATE_ENTROPY,
        ID_COPY_ENTROPY,
        ID_COPY_MNEMONIC,
        ID_MNEMONIC_QR,
        ID_XPRV_QR,
        ID_XPUB_QR,
        ID_YPRV_QR,
        ID_YPUB_QR,
        ID_ZPRV_QR,
        ID_ZPUB_QR,
    };

    class EncryptPasswordDialog final : public wxDialog
    {
    public:
        explicit EncryptPasswordDialog(wxWindow* parent)
        : wxDialog(parent, wxID_ANY, "Encrypt with OpenSSL AES-256-CBC",
                   wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE)
        {
            auto* root = new wxBoxSizer(wxVERTICAL);

            auto* info = new wxStaticText(
                this, wxID_ANY,
                "Enter a password to encrypt the file using AES-256-CBC\n"
                "(OpenSSL PBKDF2-HMAC-SHA256, 10,000 iterations).");
            root->Add(info, 0, wxALL, 12);

            auto* grid = new wxFlexGridSizer(2, 2, 8, 8);
            grid->AddGrowableCol(1, 1);

            grid->Add(new wxStaticText(this, wxID_ANY, "Password:"), 0, wxALIGN_CENTER_VERTICAL);
            m_password = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, wxSize(240, -1),
                                        wxTE_PASSWORD);
            grid->Add(m_password, 1, wxEXPAND);

            grid->Add(new wxStaticText(this, wxID_ANY, "Confirm password:"), 0, wxALIGN_CENTER_VERTICAL);
            m_confirm = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, wxSize(240, -1),
                                       wxTE_PASSWORD);
            grid->Add(m_confirm, 1, wxEXPAND);

            root->Add(grid, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);

            auto* buttons = CreateSeparatedButtonSizer(wxOK | wxCANCEL);
            root->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);

            SetSizerAndFit(root);
            CentreOnParent();
            m_password->SetFocus();
        }

        wxString GetPassword() const
        {
            return m_password->GetValue();
        }

        ~EncryptPasswordDialog() override
        {
            if (m_password != nullptr)
            {
                m_password->ChangeValue("");
            }

            if (m_confirm != nullptr)
            {
                m_confirm->ChangeValue("");
            }
        }

    public:
        void OnAccept(wxCommandEvent&)
        {
            const wxString pw1 = m_password->GetValue();
            const wxString pw2 = m_confirm->GetValue();
            if (pw1.IsEmpty())
            {
                wxMessageBox("Password cannot be empty.", "Invalid Password", wxOK | wxICON_WARNING, this);
                m_password->SetFocus();
                return;
            }

            if (pw1 != pw2)
            {
                wxMessageBox("Passwords do not match.", "Invalid Password", wxOK | wxICON_WARNING, this);
                m_confirm->Clear();
                m_confirm->SetFocus();
                return;
            }

            EndModal(wxID_OK);
        }

        wxTextCtrl* m_password = nullptr;
        wxTextCtrl* m_confirm = nullptr;

        wxDECLARE_EVENT_TABLE();
    };

    wxBEGIN_EVENT_TABLE(EncryptPasswordDialog, wxDialog)
    EVT_BUTTON(wxID_OK, EncryptPasswordDialog::OnAccept)
    wxEND_EVENT_TABLE()

    wxString BytesToHexUpper(const unsigned char* data, size_t len)
    {
        wxString hex;
        hex.Alloc(len * 2);
        char buf[3];
        for (size_t i = 0; i < len; ++i)
        {
            std::snprintf(buf, sizeof(buf), "%02X", data[i]);
            hex += buf;
        }

        return hex;
    }

    wxBitmap MakeQrIconBitmap(int scale)
    {
        // 15x15 stylized QR code matrix with three 5x5 finder patterns
        static const char * const kPattern[15] = {
            "#####.#.#.#####",
            "#...#..#..#...#",
            "#.#.#.#.#.#.#.#",
            "#...#.#...#...#",
            "#####.#.#.#####",
            "......##.......",
            "#.##.#.##.#.#.#",
            ".#..###.##.#..#",
            "###.#..#..#.##.",
            "......##.#..#.#",
            "#####.#.##.#.##",
            "#...#..#.#.##..",
            "#.#.#.#.##...#.",
            "#...#.#..#.#.##",
            "#####..##.#.#.#",
        };

        constexpr int kGrid = 15;
        constexpr int kBorder = 1;
        const int size = (kGrid + 2 * kBorder) * scale;

        wxImage img(size, size);
        unsigned char* rgb = img.GetData();
        std::memset(rgb, 255, static_cast<size_t>(size) * static_cast<size_t>(size) * 3);

        for (int y = 0; y < kGrid; ++y)
        {
            for (int x = 0; x < kGrid; ++x)
            {
                if (kPattern[y][x] != '#')
                {
                    continue;
                }

                for (int dy = 0; dy < scale; ++dy)
                {
                    for (int dx = 0; dx < scale; ++dx)
                    {
                        const int px = (x + kBorder) * scale + dx;
                        const int py = (y + kBorder) * scale + dy;
                        const size_t idx = (static_cast<size_t>(py) * static_cast<size_t>(size) +
                            static_cast<size_t>(px)) * 3;
                        rgb[idx] = 0x18;
                        rgb[idx + 1] = 0x18;
                        rgb[idx + 2] = 0x18;
                    }
                }
            }
        }

        return wxBitmap(img);
    }

    wxBitmapBundle MakeQrIconBundle()
    {
        wxVector<wxBitmap> bitmaps;
        bitmaps.push_back(MakeQrIconBitmap(1)); // 17x17 (1x)
        bitmaps.push_back(MakeQrIconBitmap(2)); // 34x34 (2x HiDPI)
        return wxBitmapBundle::FromBitmaps(bitmaps);
    }

    wxBitmap RenderQrCodeBitmap(const wxScopedCharBuffer& utf8, int targetSizePx)
    {
        if (utf8.length() == 0)
        {
            return wxNullBitmap;
        }

        QRcode* qr = QRcode_encodeString(utf8.data(), 0, QR_ECLEVEL_M, QR_MODE_8, 1);
        if (qr == nullptr)
        {
            return wxNullBitmap;
        }

        constexpr int kQuietZone = 4;
        const int modules = qr->width + 2 * kQuietZone;
        const int scale = std::max(3, targetSizePx / modules);
        const int imgSize = modules * scale;

        wxImage img(imgSize, imgSize);
        unsigned char* rgb = img.GetData();
        std::memset(rgb, 255, static_cast<size_t>(imgSize) * static_cast<size_t>(imgSize) * 3);

        for (int y = 0; y < qr->width; ++y)
        {
            for (int x = 0; x < qr->width; ++x)
            {
                if ((qr->data[y * qr->width + x] & 1) == 0)
                {
                    continue;
                }

                const int startX = (x + kQuietZone) * scale;
                const int startY = (y + kQuietZone) * scale;
                for (int dy = 0; dy < scale; ++dy)
                {
                    for (int dx = 0; dx < scale; ++dx)
                    {
                        const int px = startX + dx;
                        const int py = startY + dy;
                        const size_t idx = (static_cast<size_t>(py) * static_cast<size_t>(imgSize) +
                            static_cast<size_t>(px)) * 3;
                        rgb[idx] = 0;
                        rgb[idx + 1] = 0;
                        rgb[idx + 2] = 0;
                    }
                }
            }
        }

        QRcode_free(qr);
        return wxBitmap(img);
    }

    std::string NormalizeMnemonicText(const std::string& raw)
    {
        std::string out;
        out.reserve(raw.size());
        bool inSpace = true; // skip leading whitespace
        for (unsigned char ch : raw)
        {
            if (std::isspace(ch))
            {
                if (!inSpace)
                {
                    out.push_back(' ');
                    inSpace = true;
                }
            }
            else
            {
                out.push_back(static_cast<char>(ch));
                inSpace = false;
            }
        }

        if (!out.empty() && out.back() == ' ')
        {
            out.pop_back();
        }

        return out;
    }

    class QrCodeDialog final : public wxDialog
    {
    public:
        QrCodeDialog(
            wxWindow* parent,
            const wxString& title,
            const wxString& value,
            bool isSensitive)
        : wxDialog(parent, wxID_ANY, "QR Code - " + title, wxDefaultPosition, wxDefaultSize,
                   wxDEFAULT_DIALOG_STYLE)
        {
            auto* root = new wxBoxSizer(wxVERTICAL);

            auto* header = new wxStaticText(this, wxID_ANY, title);
            wxFont headerFont = header->GetFont();
            headerFont.MakeBold();
            header->SetFont(headerFont);
            root->Add(header, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP | wxLEFT | wxRIGHT, 12);

            const wxScopedCharBuffer utf8 = value.ToUTF8();
            const wxBitmap qrBmp = RenderQrCodeBitmap(utf8, 320);
            if (qrBmp.IsOk())
            {
                auto* bmpCtrl = new wxStaticBitmap(this, wxID_ANY, qrBmp);
                root->Add(bmpCtrl, 0, wxALIGN_CENTER_HORIZONTAL | wxALL, 12);
            }
            else
            {
                auto* errText = new wxStaticText(this, wxID_ANY, "Failed to generate QR code.");
                root->Add(errText, 0, wxALIGN_CENTER_HORIZONTAL | wxALL, 20);
            }

            const wxFont monoFont(wxFontInfo(9).Family(wxFONTFAMILY_TELETYPE));
            auto* textCtrl = new wxTextCtrl(
                this, wxID_ANY, value,
                wxDefaultPosition, wxSize(360, 62),
                wxTE_MULTILINE | wxTE_READONLY | wxTE_WORDWRAP);
            textCtrl->SetFont(monoFont);
            root->Add(textCtrl, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 10);

            if (isSensitive)
            {
                auto* warn = new wxStaticText(
                    this, wxID_ANY,
                    "Warning: Contains secret key material. Do not share or photograph for real funds.");
                wxFont warnFont = warn->GetFont();
                warnFont.SetPointSize(std::max(8, warnFont.GetPointSize() - 1));
                warn->SetFont(warnFont);
                warn->SetForegroundColour(wxColour(180, 40, 40));
                root->Add(warn, 0, wxALIGN_CENTER_HORIZONTAL | wxLEFT | wxRIGHT | wxBOTTOM, 8);
            }

            auto* btnRow = new wxBoxSizer(wxHORIZONTAL);
            auto* copyBtn = new wxButton(this, ID_QR_COPY, "Copy");
            auto* closeBtn = new wxButton(this, wxID_CLOSE, "Close");
            btnRow->Add(copyBtn, 0, wxRIGHT, 8);
            btnRow->Add(closeBtn, 0);
            root->Add(btnRow, 0, wxALIGN_RIGHT | wxLEFT | wxRIGHT | wxBOTTOM, 12);

            m_value = value;

            SetSizerAndFit(root);
            CentreOnParent();
        }

    public:
        void OnCopy(wxCommandEvent&)
        {
            if (wxTheClipboard->Open())
            {
                wxTheClipboard->SetData(new wxTextDataObject(m_value));
                wxTheClipboard->Close();
            }
        }

        void OnClose(wxCommandEvent&)
        {
            EndModal(wxID_CLOSE);
        }

        wxString m_value;

        wxDECLARE_EVENT_TABLE();
    };

    wxBEGIN_EVENT_TABLE(QrCodeDialog, wxDialog)
    EVT_BUTTON(ID_QR_COPY, QrCodeDialog::OnCopy)
    EVT_BUTTON(wxID_CLOSE, QrCodeDialog::OnClose)
    wxEND_EVENT_TABLE()

} // namespace

class Bip39Frame final : public wxFrame
{
public:
    Bip39Frame()
    : wxFrame(nullptr, wxID_ANY, "BIP39 Tools - SHA-256 Entropy Generator",
              wxDefaultPosition, wxDefaultSize,
        wxDEFAULT_FRAME_STYLE & ~(wxRESIZE_BORDER | wxMAXIMIZE_BOX))
    {
        BuildMenuBar();
        CreateStatusBar();

        const wxBitmapBundle qrIcon = MakeQrIconBundle();
        const wxFont monoFont(wxFontInfo(9).Family(wxFONTFAMILY_TELETYPE));

        auto* panel = new wxPanel(this);
        auto* root = new wxBoxSizer(wxVERTICAL);

        // Compute key text box width so a 111-char xprv/zpub fits without scrolling,
        // clamped so the window stays within the current display work area.
        int keyFieldWidth = 820;
        {
            const wxString sampleKey(
                "xprv9xhyeKJoxhPU6bmPBiZEoFdw5KN9Yzt2DBCy6inw1Yn3cAj6kfKPxLRyALFw2WoWhfNnJ1bfhzEss6VJuHSN4ZCG2Lzsk3sA86NupFC6wfG");
            wxClientDC dc(panel);
            dc.SetFont(monoFont);
            const wxSize textSz = dc.GetTextExtent(sampleKey);
            keyFieldWidth = textSz.GetWidth() + 24;

            const wxRect workArea = wxDisplay(this).GetClientArea();
            const int maxKeyWidth = std::max(520, workArea.GetWidth() - 320);
            keyFieldWidth = std::min(keyFieldWidth, maxKeyWidth);
        }

        // 1. Message input box (SHA-256 -> 32-byte entropy)
        auto* msgBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Message (SHA-256 hashed to entropy)");
        m_messageInput = new wxTextCtrl(
            msgBox->GetStaticBox(), ID_MESSAGE_INPUT, "",
            wxDefaultPosition, wxSize(-1, 66),
            wxTE_MULTILINE);
        m_messageInput->SetHint("Type a message here to hash with SHA-256 into 32-byte entropy...");
        msgBox->Add(m_messageInput, 0, wxEXPAND | wxALL, 6);

        auto* msgMetaRow = new wxBoxSizer(wxHORIZONTAL);
        m_lengthLabel = new wxStaticText(
            msgBox->GetStaticBox(), wxID_ANY, "Input length: 0 bytes");
        auto* clearBtn = new wxButton(msgBox->GetStaticBox(), ID_CLEAR_MESSAGE, "Clear");
        msgMetaRow->Add(m_lengthLabel, 1, wxALIGN_CENTER_VERTICAL);
        msgMetaRow->Add(clearBtn, 0, wxLEFT, 8);
        msgBox->Add(msgMetaRow, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 6);

        root->Add(msgBox, 0, wxEXPAND | wxALL, 8);

        // 2. Entropy output
        m_entropyBox = new wxStaticBoxSizer(wxHORIZONTAL, panel, "Entropy (SHA-256, 32 bytes hex)");
        m_entropyOutput = new wxTextCtrl(
            m_entropyBox->GetStaticBox(), wxID_ANY, "",
            wxDefaultPosition, wxDefaultSize,
            wxTE_READONLY);
        m_entropyOutput->SetFont(monoFont);
        auto* generateEntropyBtn = new wxButton(m_entropyBox->GetStaticBox(), ID_GENERATE_ENTROPY,
            "Generate");
        generateEntropyBtn->SetToolTip("Generate 32 bytes of cryptographically secure random entropy");
        auto* copyEntropyBtn = new wxButton(m_entropyBox->GetStaticBox(), ID_COPY_ENTROPY, "Copy");
        m_entropyBox->Add(m_entropyOutput, 1, wxALIGN_CENTER_VERTICAL | wxALL, 6);
        m_entropyBox->Add(generateEntropyBtn, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 4);
        m_entropyBox->Add(copyEntropyBtn, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);

        root->Add(m_entropyBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 8);

        // 3. Mnemonic output with Copy and QR code buttons
        m_mnemonicBox = new wxStaticBoxSizer(wxHORIZONTAL, panel, "Mnemonic (24 words)");
        m_mnemonicOutput = new wxTextCtrl(
            m_mnemonicBox->GetStaticBox(), wxID_ANY, "",
            wxDefaultPosition, wxSize(-1, 62),
            wxTE_MULTILINE | wxTE_READONLY | wxTE_WORDWRAP);
        m_mnemonicOutput->SetFont(monoFont);

        auto* mnemonicBtnCol = new wxBoxSizer(wxVERTICAL);
        auto* copyMnemonicBtn = new wxButton(m_mnemonicBox->GetStaticBox(), ID_COPY_MNEMONIC, "Copy");
        m_mnemonicQrBtn = CreateQrButton(m_mnemonicBox->GetStaticBox(), qrIcon, "Mnemonic", ID_MNEMONIC_QR);
        mnemonicBtnCol->Add(copyMnemonicBtn, 0, wxALIGN_CENTER_HORIZONTAL | wxBOTTOM, 4);
        mnemonicBtnCol->Add(m_mnemonicQrBtn, 0, wxALIGN_CENTER_HORIZONTAL);

        m_mnemonicBox->Add(m_mnemonicOutput, 1, wxEXPAND | wxALL, 6);
        m_mnemonicBox->Add(mnemonicBtnCol, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);

        root->Add(m_mnemonicBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 8);

        // 4. Account extended keys (BIP44 / BIP49 / BIP84) with QR code icon buttons
        auto* keysBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Account Extended Keys");
        auto* keyTabs = new wxNotebook(keysBox->GetStaticBox(), wxID_ANY);

        struct KeyRowSpec
        {
            const char* label;
            const char* qrTitle;
            bool sensitive;
            int qrId;
            wxTextCtrl**field;
            wxBitmapButton**qrBtn;
            int tab;
        };

        const std::array<KeyRowSpec, 6> rows = {
            {
                {
                    "Account xprv:", "BIP44 xprv", true, ID_XPRV_QR, &m_xprvOutput, &m_xprvQrBtn, 0
                },
                    {"Account xpub:", "BIP44 xpub", false, ID_XPUB_QR, &m_xpubOutput, &m_xpubQrBtn, 0},
                    {"Account yprv:", "BIP49 yprv", true, ID_YPRV_QR, &m_yprvOutput, &m_yprvQrBtn, 1},
                    {"Account ypub:", "BIP49 ypub", false, ID_YPUB_QR, &m_ypubOutput, &m_ypubQrBtn, 1},
                    {"Account zprv:", "BIP84 zprv", true, ID_ZPRV_QR, &m_zprvOutput, &m_zprvQrBtn, 2},
                    {"Account zpub:", "BIP84 zpub", false, ID_ZPUB_QR, &m_zpubOutput, &m_zpubQrBtn, 2},
        }};

        const std::array<const char*, 3> tabNames = {"BIP44", "BIP49", "BIP84"};
        std::array<wxPanel*, 3> tabPanels;
        std::array<wxFlexGridSizer*, 3> tabGrids;
        for (size_t i = 0; i < tabNames.size(); ++i)
        {
            tabPanels[i] = new wxPanel(keyTabs);
            tabGrids[i] = new wxFlexGridSizer(2, 3, 4, 8);
            tabGrids[i]->AddGrowableCol(1, 1);
            tabPanels[i]->SetSizer(tabGrids[i]);
            keyTabs->AddPage(tabPanels[i], tabNames[i]);
        }

        for (const auto& row : rows)
        {
            auto* parent = tabPanels[row.tab];
            auto* grid = tabGrids[row.tab];
            auto* label = new wxStaticText(parent, wxID_ANY, row.label);
            auto* field = new wxTextCtrl(
                parent, wxID_ANY, "",
                wxDefaultPosition, wxSize(keyFieldWidth, -1),
                wxTE_READONLY);
            field->SetFont(monoFont);
            field->SetMinSize(wxSize(keyFieldWidth, -1));
            auto* qrBtn = CreateQrButton(parent, qrIcon, row.qrTitle, row.qrId);
            const int rowHeight = std::max(26, field->GetBestSize().GetHeight());
            qrBtn->SetMinSize(wxSize(rowHeight, rowHeight));

            *row.field = field;
            *row.qrBtn = qrBtn;

            grid->Add(label, 0, wxALIGN_CENTER_VERTICAL);
            grid->Add(field, 1, wxEXPAND | wxALIGN_CENTER_VERTICAL);
            grid->Add(qrBtn, 0, wxALIGN_CENTER_VERTICAL);

        }

        keysBox->Add(keyTabs, 1, wxEXPAND | wxALL, 6);
        root->Add(keysBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 8);

        // Security warning
        auto* warning = new wxStaticText(
            panel, wxID_ANY,
            "Warning: For testing and educational use only. Keys derived from typed messages are not safe for real funds.");
        wxFont warnFont = warning->GetFont();
        warnFont.SetPointSize(std::max(8, warnFont.GetPointSize() - 1));
        warning->SetFont(warnFont);
        warning->SetForegroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
        root->Add(warning, 0, wxLEFT | wxRIGHT | wxBOTTOM, 8);

        panel->SetSizer(root);
        auto* frameSizer = new wxBoxSizer(wxVERTICAL);
        frameSizer->Add(panel, 1, wxEXPAND);
        SetSizerAndFit(frameSizer);
        Centre();

        SetStatusText("Ready — type a message or open an entropy/mnemonic file from the File menu.");
        SetQrButtonsEnabled(false);

        OnGenerateRandomEntropy();

        m_messageInput->SetFocus();
    }

private:
    void BuildMenuBar()
    {
        auto* menuBar = new wxMenuBar();

        auto* fileMenu = new wxMenu();
        fileMenu->Append(ID_OPEN_ENTROPY, "Open Entropy File (32 bytes)...\tCtrl+O",
                         "Load a 32-byte raw or AES-256-CBC encrypted entropy file");
        fileMenu->Append(ID_OPEN_MNEMONIC, "Open Mnemonic File...\tCtrl+M",
                         "Load and validate a plain or AES-256-CBC encrypted mnemonic file");
        fileMenu->AppendSeparator();
        fileMenu->Append(ID_SAVE_ENTROPY, "Save Entropy to .bin File...\tCtrl+S",
                         "Save entropy to a .bin file (optionally encrypted with AES-256-CBC)");
        fileMenu->Append(ID_SAVE_MNEMONIC, "Save Mnemonic to .txt File...\tCtrl+Shift+S",
                         "Save mnemonic to a .txt file (optionally encrypted with AES-256-CBC)");
        fileMenu->AppendSeparator();
        fileMenu->Append(wxID_EXIT, "Exit\tCtrl+Q");
        menuBar->Append(fileMenu, "&File");

        auto* helpMenu = new wxMenu();
        helpMenu->Append(wxID_ABOUT, "&About...\tF1", "Show application info and MIT license");
        menuBar->Append(helpMenu, "&Help");

        SetMenuBar(menuBar);
    }

    wxBitmapButton* CreateQrButton(
        wxWindow* parent,
        const wxBitmapBundle& icon,
        const char* label,
        int id)
    {
        auto* btn = new wxBitmapButton(parent, id, icon, wxDefaultPosition, wxDefaultSize,
            wxBU_AUTODRAW);
        btn->SetToolTip(wxString::Format("Show QR code for %s", label));
        return btn;
    }

    void SetQrButtonsEnabled(bool enabled)
    {
        m_mnemonicQrBtn->Enable(enabled);
        m_xprvQrBtn->Enable(enabled);
        m_xpubQrBtn->Enable(enabled);
        m_yprvQrBtn->Enable(enabled);
        m_ypubQrBtn->Enable(enabled);
        m_zprvQrBtn->Enable(enabled);
        m_zpubQrBtn->Enable(enabled);
        if (auto * menuBar = GetMenuBar())
        {
            menuBar->Enable(ID_SAVE_ENTROPY, enabled);
            menuBar->Enable(ID_SAVE_MNEMONIC, enabled);
        }
    }

    void ClearOutputs()
    {
        OPENSSL_cleanse(m_entropy, sizeof(m_entropy));
        m_entropyLen = 0;
        m_lengthLabel->SetLabel("Input length: 0 bytes");
        m_entropyBox->GetStaticBox()->SetLabel("Entropy (SHA-256, 32 bytes hex)");
        m_mnemonicBox->GetStaticBox()->SetLabel("Mnemonic (24 words)");
        m_entropyOutput->ChangeValue("");
        m_mnemonicOutput->ChangeValue("");
        m_xprvOutput->ChangeValue("");
        m_xpubOutput->ChangeValue("");
        m_yprvOutput->ChangeValue("");
        m_ypubOutput->ChangeValue("");
        m_zprvOutput->ChangeValue("");
        m_zpubOutput->ChangeValue("");
        SetQrButtonsEnabled(false);
        SetStatusText("Ready — type a message or open an entropy/mnemonic file from the File menu.");
    }

    void PopulateKeysFromMnemonic(const char* mnemonic)
    {
        unsigned char seed[64];
        if (!bitcoin_mnemonic_to_seed(mnemonic, "", seed))
        {
            OPENSSL_cleanse(seed, sizeof(seed));
            ClearOutputs();
            wxMessageBox("Failed to normalize the mnemonic or derive its seed.",
                         "Key Derivation Error", wxOK | wxICON_ERROR, this);
            return;
        }

        char prv[128] = {0};
        char pub[128] = {0};

        bool ok = bip_calculation_from_seed(seed, 44, prv, pub);
        m_xprvOutput->ChangeValue(wxString::FromAscii(prv));
        m_xpubOutput->ChangeValue(wxString::FromAscii(pub));

        ok = bip_calculation_from_seed(seed, 49, prv, pub) && ok;
        m_yprvOutput->ChangeValue(wxString::FromAscii(prv));
        m_ypubOutput->ChangeValue(wxString::FromAscii(pub));

        ok = bip_calculation_from_seed(seed, 84, prv, pub) && ok;
        m_zprvOutput->ChangeValue(wxString::FromAscii(prv));
        m_zpubOutput->ChangeValue(wxString::FromAscii(pub));

        OPENSSL_cleanse(seed, sizeof(seed));
        OPENSSL_cleanse(prv, sizeof(prv));
        OPENSSL_cleanse(pub, sizeof(pub));
        if (!ok)
        {
            ClearOutputs();
            wxMessageBox("BIP32 key derivation failed. No keys were displayed.",
                         "Key Derivation Error", wxOK | wxICON_ERROR, this);
        }
    }

    void UpdateFromMessage()
    {
        const wxString message = m_messageInput->GetValue();
        if (message.IsEmpty())
        {
            ClearOutputs();
            return;
        }

        const wxScopedCharBuffer utf8 = message.ToUTF8();
        const auto* data = reinterpret_cast<const unsigned char*>(utf8.data());
        const size_t dataLen = utf8.length();

        m_lengthLabel->SetLabel(wxString::Format("Input length: %zu byte%s", dataLen,
            dataLen == 1 ? "" : "s"));
        m_entropyBox->GetStaticBox()->SetLabel("Entropy (SHA-256, 32 bytes hex)");
        m_mnemonicBox->GetStaticBox()->SetLabel("Mnemonic (24 words)");

        unsigned char entropy[32];
        sha256_hash(data, dataLen, entropy);
        std::memcpy(m_entropy, entropy, 32);
        m_entropyLen = 32;
        m_entropyOutput->ChangeValue(BytesToHexUpper(entropy, sizeof(entropy)));

        char mnemonic[1024] = {0};
        entropy_to_mnemonic(entropy, mnemonic);
        m_mnemonicOutput->ChangeValue(wxString::FromUTF8(mnemonic));

        PopulateKeysFromMnemonic(mnemonic);
        SetQrButtonsEnabled(true);

        OPENSSL_cleanse(entropy, sizeof(entropy));
        OPENSSL_cleanse(mnemonic, sizeof(mnemonic));

        SetStatusText("Updated SHA-256 entropy, 24-word mnemonic, and BIP44/49/84 keys.");
    }

    bool DecryptBufferWithPrompt(
        const unsigned char* encrypted,
        size_t encryptedLen,
        std::vector<unsigned char>& outPlain)
    {
        const wxString password = wxGetPasswordFromUser(
            "This file is encrypted with OpenSSL AES-256-CBC.\nEnter password to decrypt:",
            "Decrypt File", "", this);
        if (password.IsEmpty())
        {
            return false;
        }

        const wxScopedCharBuffer pwUtf8 = password.ToUTF8();
        outPlain.resize(encryptedLen);
        size_t plainLen = 0;
        const bool ok = aes256_cbc_decrypt_openssl(
            encrypted, encryptedLen,
            pwUtf8.data(), pwUtf8.length(),
            outPlain.data(), outPlain.size(), &plainLen);

        if (!ok)
        {
            OPENSSL_cleanse(outPlain.data(), outPlain.size());
            outPlain.clear();
            wxMessageBox(
                "Failed to decrypt file. Check the password and verify it was encrypted with "
                "OpenSSL AES-256-CBC (-pbkdf2).",
                "Decryption Failed", wxOK | wxICON_ERROR, this);
            return false;
        }

        outPlain.resize(plainLen);
        return true;
    }

    void SaveDataWithOptionalEncryption(
        const unsigned char* plainData,
        size_t plainLen,
        const wxString& defaultFilename,
        const wxString& wildcard,
        const wxString& label)
    {
        const int encryptChoice = wxMessageBox(
            wxString::Format("Do you want to encrypt this %s file with OpenSSL AES-256-CBC?", label),
            "Encrypt File?", wxYES_NO | wxCANCEL | wxICON_QUESTION, this);
        if (encryptChoice == wxCANCEL)
        {
            return;
        }

        const bool shouldEncrypt = (encryptChoice == wxYES);
        std::vector<unsigned char> encrypted;
        const unsigned char* dataToWrite = plainData;
        size_t writeLen = plainLen;

        if (shouldEncrypt)
        {
            EncryptPasswordDialog pwDlg(this);
            if (pwDlg.ShowModal() != wxID_OK)
            {
                return;
            }

            const wxString password = pwDlg.GetPassword();
            const wxScopedCharBuffer pwUtf8 = password.ToUTF8();

            encrypted.resize(16 + plainLen + 16);
            size_t encLen = 0;
            if (!aes256_cbc_encrypt_openssl(
                plainData, plainLen,
                pwUtf8.data(), pwUtf8.length(),
                encrypted.data(), encrypted.size(), &encLen))
            {
                OPENSSL_cleanse(encrypted.data(), encrypted.size());
                wxMessageBox("Failed to encrypt file with AES-256-CBC.", "Encryption Error",
                             wxOK | wxICON_ERROR, this);
                return;
            }

            encrypted.resize(encLen);
            dataToWrite = encrypted.data();
            writeLen = encrypted.size();
        }

        wxFileDialog dlg(
            this,
            wxString::Format("Save %s", label),
            "",
            defaultFilename,
            wildcard,
            wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
        if (dlg.ShowModal() != wxID_OK)
        {
            if (!encrypted.empty())
            {
                OPENSSL_cleanse(encrypted.data(), encrypted.size());
            }

            return;
        }

        const wxString path = dlg.GetPath();
        const wxScopedCharBuffer pathUtf8 = path.ToUTF8();
        std::ofstream out(pathUtf8.data(), std::ios::binary | std::ios::trunc);
        if (!out)
        {
            if (!encrypted.empty())
            {
                OPENSSL_cleanse(encrypted.data(), encrypted.size());
            }

            wxMessageBox("Failed to open destination file for writing.", "Save Error",
                         wxOK | wxICON_ERROR, this);
            return;
        }

        out.write(reinterpret_cast<const char*>(dataToWrite), static_cast<std::streamsize>(writeLen));
        const bool writeOk = out.good();
        out.close();

        if (!encrypted.empty())
        {
            OPENSSL_cleanse(encrypted.data(), encrypted.size());
        }

        if (!writeOk)
        {
            wxMessageBox("Failed while writing to the destination file.", "Save Error",
                         wxOK | wxICON_ERROR, this);
            return;
        }

        const wxString filename = wxFileName(path).GetFullName();
        if (shouldEncrypt)
        {
            SetStatusText(wxString::Format("Saved AES-256-CBC encrypted %s to %s.", label, filename));
        }
        else
        {
            SetStatusText(wxString::Format("Saved unencrypted %s to %s.", label, filename));
        }
    }

    void OnGenerateRandomEntropy()
    {
        unsigned char entropy[32];
        if (!generate_random_entropy(entropy))
        {
            OPENSSL_cleanse(entropy, sizeof(entropy));
            wxMessageBox("Failed to generate random entropy from OpenSSL.", "Error",
                         wxOK | wxICON_ERROR, this);
            return;
        }

        std::memcpy(m_entropy, entropy, 32);
        m_entropyLen = 32;
        m_messageInput->ChangeValue("");
        m_lengthLabel->SetLabel("Source: random (32 bytes, CSPRNG)");
        m_entropyBox->GetStaticBox()->SetLabel("Entropy (random, 32 bytes hex)");
        m_mnemonicBox->GetStaticBox()->SetLabel("Mnemonic (24 words)");
        m_entropyOutput->ChangeValue(BytesToHexUpper(entropy, 32));

        char mnemonic[1024] = {0};
        entropy_to_mnemonic(entropy, mnemonic);
        m_mnemonicOutput->ChangeValue(wxString::FromUTF8(mnemonic));

        PopulateKeysFromMnemonic(mnemonic);
        SetQrButtonsEnabled(true);

        OPENSSL_cleanse(entropy, sizeof(entropy));
        OPENSSL_cleanse(mnemonic, sizeof(mnemonic));

        SetStatusText("Generated 32 bytes of random entropy.");
    }

    void OnSaveEntropyFile()
    {
        if (m_entropyLen == 0)
        {
            SetStatusText("No entropy available to save.");
            return;
        }

        SaveDataWithOptionalEncryption(
            m_entropy, m_entropyLen,
            "entropy.bin",
            "Binary entropy files (*.bin)|*.bin|All files (*.*)|*.*",
            wxString::Format("entropy (%zu bytes)", m_entropyLen));
    }

    void OnSaveMnemonicFile()
    {
        const wxString mnemonic = m_mnemonicOutput->GetValue();
        if (mnemonic.IsEmpty())
        {
            SetStatusText("No mnemonic available to save.");
            return;
        }

        const wxScopedCharBuffer utf8 = mnemonic.ToUTF8();
        std::vector<unsigned char> plain(utf8.length() + 1);
        std::memcpy(plain.data(), utf8.data(), utf8.length());
        plain[utf8.length()] = '\n';

        SaveDataWithOptionalEncryption(
            plain.data(), plain.size(),
            "mnemonic.txt",
            "Text files (*.txt)|*.txt|All files (*.*)|*.*",
            "mnemonic");

        OPENSSL_cleanse(plain.data(), plain.size());
    }

    void OnOpenEntropyFile()
    {
        wxFileDialog dlg(
            this,
            "Open 32-byte Entropy File",
            "",
            "",
            "Binary entropy files (*.bin)|*.bin|All files (*.*)|*.*",
            wxFD_OPEN | wxFD_FILE_MUST_EXIST);
        if (dlg.ShowModal() != wxID_OK)
        {
            return;
        }

        const wxString path = dlg.GetPath();
        const wxScopedCharBuffer pathUtf8 = path.ToUTF8();
        std::ifstream file(pathUtf8.data(), std::ios::binary);
        if (!file)
        {
            wxMessageBox("Failed to open the selected entropy file.", "Error", wxOK | wxICON_ERROR, this);
            return;
        }

        constexpr size_t kMaxEntropyFile = 256;
        std::vector<unsigned char> fileData(kMaxEntropyFile);
        file.read(reinterpret_cast<char*>(fileData.data()), static_cast<std::streamsize>(kMaxEntropyFile));
        const auto bytesRead = static_cast<size_t>(file.gcount());
        const bool tooLarge = bytesRead == kMaxEntropyFile && file.peek() != EOF;
        file.close();
        fileData.resize(bytesRead);

        bool wasEncrypted = false;
        std::vector<unsigned char> entropyData;
        if (bytesRead != 32 && is_openssl_salted(fileData.data(), fileData.size()))
        {
            wasEncrypted = true;
            if (!DecryptBufferWithPrompt(fileData.data(), fileData.size(), entropyData))
            {
                return;
            }
        }
        else
        {
            entropyData = std::move(fileData);
        }

        if (tooLarge || entropyData.size() != 32)
        {
            const size_t actualLen = entropyData.size();
            OPENSSL_cleanse(entropyData.data(), entropyData.size());
            const wxString countText = (actualLen == kMaxEntropyFile)
            ? wxString("more than 32")
            : wxString::Format("%zu", actualLen);
            wxMessageBox(
                wxString::Format("Expected exactly 32 bytes of entropy, but got %s bytes.", countText),
                "Invalid Entropy File", wxOK | wxICON_ERROR, this);
            return;
        }

        const wxString filename = wxFileName(path).GetFullName();
        std::memcpy(m_entropy, entropyData.data(), 32);
        m_entropyLen = 32;
        m_messageInput->ChangeValue("");
        m_lengthLabel->SetLabel(wxString::Format(
            "Source: %sfile (%s, 32 bytes entropy)", wasEncrypted ? "encrypted " : "", filename));
        m_entropyBox->GetStaticBox()->SetLabel("Entropy (from file, 32 bytes hex)");
        m_mnemonicBox->GetStaticBox()->SetLabel("Mnemonic (24 words)");
        m_entropyOutput->ChangeValue(BytesToHexUpper(entropyData.data(), 32));

        char mnemonic[1024] = {0};
        entropy_to_mnemonic(entropyData.data(), mnemonic);
        m_mnemonicOutput->ChangeValue(wxString::FromUTF8(mnemonic));

        PopulateKeysFromMnemonic(mnemonic);
        SetQrButtonsEnabled(true);

        OPENSSL_cleanse(entropyData.data(), entropyData.size());
        OPENSSL_cleanse(mnemonic, sizeof(mnemonic));

        SetStatusText(wxString::Format("Loaded 32-byte %sentropy from %s.",
                                       wasEncrypted ? "decrypted " : "", filename));
    }

    void OnOpenMnemonicFile()
    {
        wxFileDialog dlg(
            this,
            "Open BIP39 Mnemonic File",
            "",
            "",
            "Text files (*.txt)|*.txt|All files (*.*)|*.*",
            wxFD_OPEN | wxFD_FILE_MUST_EXIST);
        if (dlg.ShowModal() != wxID_OK)
        {
            return;
        }

        const wxString path = dlg.GetPath();
        const wxScopedCharBuffer pathUtf8 = path.ToUTF8();
        std::ifstream file(pathUtf8.data(), std::ios::binary);
        if (!file)
        {
            wxMessageBox("Failed to open the selected mnemonic file.", "Error", wxOK | wxICON_ERROR, this);
            return;
        }

        constexpr size_t kMaxMnemonicFile = 4096;
        std::vector<unsigned char> fileData(kMaxMnemonicFile);
        file.read(reinterpret_cast<char*>(fileData.data()), static_cast<std::streamsize>(kMaxMnemonicFile));
        const size_t bytesRead = static_cast<size_t>(file.gcount());
        const bool tooLarge = bytesRead == kMaxMnemonicFile && file.peek() != EOF;
        fileData.resize(bytesRead);
        file.close();
        if (tooLarge)
        {
            OPENSSL_cleanse(fileData.data(), fileData.size());
            wxMessageBox("The selected mnemonic file exceeds the 4096-byte limit.",
                         "Invalid Mnemonic File", wxOK | wxICON_ERROR, this);
            return;
        }

        bool wasEncrypted = false;
        std::vector<unsigned char> plainData;
        if (is_openssl_salted(fileData.data(), fileData.size()))
        {
            wasEncrypted = true;
            if (!DecryptBufferWithPrompt(fileData.data(), fileData.size(), plainData))
            {
                return;
            }
        }
        else
        {
            plainData = std::move(fileData);
        }

        std::string raw(reinterpret_cast<const char*>(plainData.data()), plainData.size());
        OPENSSL_cleanse(plainData.data(), plainData.size());

        std::string cleaned = NormalizeMnemonicText(raw);
        OPENSSL_cleanse(raw.data(), raw.size());

        if (cleaned.empty())
        {
            wxMessageBox("The selected mnemonic file is empty.", "Invalid Mnemonic File", wxOK | wxICON_ERROR,
                this);
            return;
        }

        if (cleaned.size() >= 1024)
        {
            OPENSSL_cleanse(cleaned.data(), cleaned.size());
            wxMessageBox("The selected mnemonic file is too large.", "Invalid Mnemonic File",
                wxOK | wxICON_ERROR, this);
            return;
        }

        unsigned char entropy[32] = {0};
        size_t entropyLen = 0;
        const int status = mnemonic_to_entropy(cleaned.c_str(), entropy, &entropyLen);
        if (status != 0)
        {
            OPENSSL_cleanse(cleaned.data(), cleaned.size());
            OPENSSL_cleanse(entropy, sizeof(entropy));
            wxString reason;
            switch (status)
            {
            case -1:
                reason = "One or more words are not in the BIP39 wordlist.";
                break;
            case -2:
                reason = "Mnemonic checksum validation failed.";
                break;
            case -3:
                reason = "Only 12-word or 24-word mnemonics are supported.";
                break;
            default:
                reason = wxString::Format("Failed to decode mnemonic (error %d).", status);
                break;
            }

            wxMessageBox(reason, "Invalid Mnemonic File", wxOK | wxICON_ERROR, this);
            return;
        }

        const int wordCount = (entropyLen == 16) ? 12 : 24;
        const wxString filename = wxFileName(path).GetFullName();

        std::memcpy(m_entropy, entropy, entropyLen);
        m_entropyLen = entropyLen;
        m_messageInput->ChangeValue("");
        m_lengthLabel->SetLabel(wxString::Format(
            "Source: %sfile (%s, %d words)", wasEncrypted ? "encrypted " : "", filename, wordCount));
        m_entropyBox->GetStaticBox()->SetLabel(
            wxString::Format("Entropy (recovered from mnemonic, %zu bytes hex)", entropyLen));
        m_mnemonicBox->GetStaticBox()->SetLabel(wxString::Format("Mnemonic (%d words)", wordCount));

        m_entropyOutput->ChangeValue(BytesToHexUpper(entropy, entropyLen));
        m_mnemonicOutput->ChangeValue(wxString::FromUTF8(cleaned));

        PopulateKeysFromMnemonic(cleaned.c_str());
        SetQrButtonsEnabled(true);

        OPENSSL_cleanse(entropy, sizeof(entropy));
        OPENSSL_cleanse(cleaned.data(), cleaned.size());

        SetStatusText(wxString::Format("Loaded valid %d-word %smnemonic from %s.",
                                       wordCount, wasEncrypted ? "decrypted " : "", filename));
    }

    void OnAbout()
    {
        wxAboutDialogInfo info;
        info.SetName("BIP39 Tools");
        info.SetVersion("1.0");
        info.SetDescription(
            "Derives BIP39 mnemonics and BIP44/BIP49/BIP84 extended keys from\n"
            "typed messages (SHA-256), 32-byte entropy files, or mnemonic files,\n"
            "with built-in QR code generation.\n\n"
            "License: MIT");
        info.SetCopyright("(C) 2026 cyberjuf");
        info.SetLicence(kMitLicenseText);
        wxAboutBox(info, this);
    }

    void ShowQrForText(const wxString& title, const wxString& value, bool isSensitive)
    {
        if (value.IsEmpty())
        {
            SetStatusText(wxString::Format("%s is empty — nothing to encode.", title));
            return;
        }

        QrCodeDialog dlg(this, title, value, isSensitive);
        dlg.ShowModal();
    }

    void CopyToClipboard(const wxString& value, const char* label)
    {
        if (value.IsEmpty())
        {
            SetStatusText(wxString::Format("%s is empty — nothing to copy.", label));
            return;
        }

        if (wxTheClipboard->Open())
        {
            wxTheClipboard->SetData(new wxTextDataObject(value));
            wxTheClipboard->Close();
            SetStatusText(wxString::Format("Copied %s to clipboard.", label));
        }
        else
        {
            SetStatusText("Failed to open clipboard.");
        }
    }

    void OnMessageChanged(wxCommandEvent&)
    {
        UpdateFromMessage();
    }

    void OnClearMessage(wxCommandEvent&)
    {
        m_messageInput->Clear();
        m_messageInput->SetFocus();
    }

    void OnCopyEntropy(wxCommandEvent&)
    {
        CopyToClipboard(m_entropyOutput->GetValue(), "Entropy");
    }

    void OnCopyMnemonic(wxCommandEvent&)
    {
        CopyToClipboard(m_mnemonicOutput->GetValue(), "Mnemonic");
    }

    void OnShowQr(wxCommandEvent& event)
    {
        switch (event.GetId())
        {
        case ID_MNEMONIC_QR:
            ShowQrForText("Mnemonic", m_mnemonicOutput->GetValue(), true);
            break;
        case ID_XPRV_QR:
            ShowQrForText("BIP44 xprv", m_xprvOutput->GetValue(), true);
            break;
        case ID_XPUB_QR:
            ShowQrForText("BIP44 xpub", m_xpubOutput->GetValue(), false);
            break;
        case ID_YPRV_QR:
            ShowQrForText("BIP49 yprv", m_yprvOutput->GetValue(), true);
            break;
        case ID_YPUB_QR:
            ShowQrForText("BIP49 ypub", m_ypubOutput->GetValue(), false);
            break;
        case ID_ZPRV_QR:
            ShowQrForText("BIP84 zprv", m_zprvOutput->GetValue(), true);
            break;
        case ID_ZPUB_QR:
            ShowQrForText("BIP84 zpub", m_zpubOutput->GetValue(), false);
            break;
        }
    }

    void OnExit(wxCommandEvent&)
    {
        Close(true);
    }

    void OnGenerateEntropyEvent(wxCommandEvent&)
    {
        OnGenerateRandomEntropy();
    }

    void OnOpenEntropyEvent(wxCommandEvent&)
    {
        OnOpenEntropyFile();
    }

    void OnOpenMnemonicEvent(wxCommandEvent&)
    {
        OnOpenMnemonicFile();
    }

    void OnSaveEntropyEvent(wxCommandEvent&)
    {
        OnSaveEntropyFile();
    }

    void OnSaveMnemonicEvent(wxCommandEvent&)
    {
        OnSaveMnemonicFile();
    }

    void OnAboutEvent(wxCommandEvent&)
    {
        OnAbout();
    }

    wxStaticBoxSizer* m_entropyBox = nullptr;
    wxStaticBoxSizer* m_mnemonicBox = nullptr;
    wxTextCtrl* m_messageInput = nullptr;
    wxStaticText* m_lengthLabel = nullptr;
    wxTextCtrl* m_entropyOutput = nullptr;
    wxTextCtrl* m_mnemonicOutput = nullptr;
    wxTextCtrl* m_xprvOutput = nullptr;
    wxTextCtrl* m_xpubOutput = nullptr;
    wxTextCtrl* m_yprvOutput = nullptr;
    wxTextCtrl* m_ypubOutput = nullptr;
    wxTextCtrl* m_zprvOutput = nullptr;
    wxTextCtrl* m_zpubOutput = nullptr;

    wxBitmapButton* m_mnemonicQrBtn = nullptr;
    wxBitmapButton* m_xprvQrBtn = nullptr;
    wxBitmapButton* m_xpubQrBtn = nullptr;
    wxBitmapButton* m_yprvQrBtn = nullptr;
    wxBitmapButton* m_ypubQrBtn = nullptr;
    wxBitmapButton* m_zprvQrBtn = nullptr;
    wxBitmapButton* m_zpubQrBtn = nullptr;

    unsigned char m_entropy[32] = {0};
    size_t m_entropyLen = 0;

    wxDECLARE_EVENT_TABLE();
};

wxBEGIN_EVENT_TABLE(Bip39Frame, wxFrame)
EVT_TEXT(ID_MESSAGE_INPUT, Bip39Frame::OnMessageChanged)
EVT_BUTTON(ID_CLEAR_MESSAGE, Bip39Frame::OnClearMessage)
EVT_BUTTON(ID_GENERATE_ENTROPY, Bip39Frame::OnGenerateEntropyEvent)
EVT_BUTTON(ID_COPY_ENTROPY, Bip39Frame::OnCopyEntropy)
EVT_BUTTON(ID_COPY_MNEMONIC, Bip39Frame::OnCopyMnemonic)
EVT_BUTTON(ID_MNEMONIC_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_XPRV_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_XPUB_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_YPRV_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_YPUB_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_ZPRV_QR, Bip39Frame::OnShowQr)
EVT_BUTTON(ID_ZPUB_QR, Bip39Frame::OnShowQr)
EVT_MENU(ID_OPEN_ENTROPY, Bip39Frame::OnOpenEntropyEvent)
EVT_MENU(ID_OPEN_MNEMONIC, Bip39Frame::OnOpenMnemonicEvent)
EVT_MENU(ID_SAVE_ENTROPY, Bip39Frame::OnSaveEntropyEvent)
EVT_MENU(ID_SAVE_MNEMONIC, Bip39Frame::OnSaveMnemonicEvent)
EVT_MENU(wxID_EXIT, Bip39Frame::OnExit)
EVT_MENU(wxID_ABOUT, Bip39Frame::OnAboutEvent)
wxEND_EVENT_TABLE()

class Bip39App final : public wxApp
{
public:
    bool OnInit() override
    {
        if (!wxApp::OnInit())
        {
            return false;
        }

        auto* frame = new Bip39Frame();
        frame->Show(true);
        return true;
    }
};

wxIMPLEMENT_APP(Bip39App);
