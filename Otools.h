#include <iostream>
#include <string>
#include <fstream>
#include <cstdio>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

#include <cryptopp/cryptlib.h>
#include <cryptopp/rijndael.h>
#include <cryptopp/modes.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <cryptopp/hex.h>
#include <cryptopp/md5.h>
#include <cryptopp/pwdbased.h>

std::string DCryptText(std::string ciphertext, CryptoPP::byte *passwordPoint, size_t passwordSize, CryptoPP::byte *salt, size_t saltSize);
std::string EncryptText(std::string plaintext, CryptoPP::byte *passwordPoint, size_t passwordSize, CryptoPP::byte *salt, size_t saltSize);

const size_t KEY_SIZE = CryptoPP::AES::MAX_KEYLENGTH;
const size_t IV_SIZE = CryptoPP::AES::BLOCKSIZE;
const size_t DEFAULT_CREDENTIALS_SIZE = 64;

bool FileExists(std::string path){
    char pathC[path.size()+1];
    strcpy(pathC, path.c_str());
    struct stat sb;
    if(stat(pathC, &sb)!=0){
        return 0;
    }
    else{
        return 1;
    }
}

int GetLastCharPos(std::string s, char c){
    for(int i=s.size()-1; i>=0; i--){
        if(s[i]==c){
            return i;
        }
    }
    return -1;
}


// Add file id to the start of its name
std::string AddFileId(std::string path, int id){
    int slashPos = GetLastCharPos(path, '/');
    return path.substr(0, slashPos+1)+std::to_string(id)+'_'+path.substr(slashPos+1, path.size()-slashPos-1);
}


// Join file name and workind directory to make a file path
std::string GetPath(std::string wd, std::string file){
    std::string path;
    if(file[0]=='/'){
        path = file;
    }
    else if(file[0]=='~'){
        path = getenv("HOME")+file.substr(1, file.size()-1);
    }
    else if(file[0]=='.' && file[1]=='/'){
        path = wd+'/'+file.substr(2, file.size()-2);
    }
    else{
        path = wd+file;
    }
    return path;
}

int GetFileId(std::string path){
    int slashPos=GetLastCharPos(path, '/'), floorPos=GetLastCharPos(path, '_');
    if(floorPos==-1){
        return -1;
    }
    else{
        return stoi(path.substr(slashPos+1, floorPos-slashPos-1));
    }
}

std::string ByteToString(const CryptoPP::byte *arr, size_t arrSize) {
    return std::string(reinterpret_cast<const char*>(arr), arrSize);
}

CryptoPP::byte *StringToByte(std::string s){
    CryptoPP::byte *arr = new CryptoPP::byte[s.size()];
    memcpy(arr, s.data(), s.size());
    return arr;
}

std::string ReadLocalFile(std::string path){
    std::ifstream in(path, std::ios::binary);
    char c;
    std::string txt;
    while(in.get(c)){
        txt += c;
    }
    in.close();
    return txt;
}

void WriteLocalFile(std::string path, std::string txt){
    std::ofstream out(path, std::ios::binary);
    out << txt;
    out.close();
    return;
}

std::string ReadRemoteFile(std::string path){
    std::ifstream in(std::string(getenv("HOME"))+"/Projects/OneCrypt/azkaban"+path, std::ios::binary);
    char c;
    std::string txt;
    while(in.get(c)){
        txt += c;
    }
    in.close();
    return txt;
}

void WriteRemoteFile(std::string path, std::string content){
    std::ofstream out(std::string(getenv("HOME"))+"/Projects/OneCrypt/azkaban"+path, std::ios::binary);
    out << content;
    out.close();
    return;
}


// Derive Key and IV from password and salt
std::pair<CryptoPP::byte *, CryptoPP::byte *> DeriveCredentials(CryptoPP::byte *passwordPoint, size_t passwordSize, CryptoPP::byte *saltPoint, size_t saltSize){
    CryptoPP::byte *key = new CryptoPP::byte[KEY_SIZE];
    CryptoPP::byte *iv = new CryptoPP::byte[IV_SIZE];
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> pbkdf;
    CryptoPP::byte derived[KEY_SIZE + IV_SIZE];
    pbkdf.DeriveKey(derived, sizeof(derived), 0, passwordPoint, passwordSize, saltPoint, saltSize, 200'000);
    memcpy(key, derived, KEY_SIZE);
    memcpy(iv, derived + KEY_SIZE, IV_SIZE);
    return {key, iv};
}


// Read or write to password vault
std::pair<std::string, std::string> ManageVault(std::string newEntry, int nrOfEntry = 0){
    std::string password = getpass("Provide vault password: ");
    CryptoPP::byte *passwordPoint = StringToByte(password);
    CryptoPP::byte *saltPoint = StringToByte(ReadLocalFile(std::string(getenv("HOME"))+"/Projects/OneCrypt/keysSalt.txt"));
    std::string keys = ReadLocalFile(std::string(getenv("HOME"))+"/Projects/OneCrypt/keys.txt");


    std::string decKeys = DCryptText(keys, passwordPoint, password.size(), saltPoint, DEFAULT_CREDENTIALS_SIZE);
    if(newEntry!=""){
        decKeys += newEntry;
        
        WriteLocalFile(std::string(getenv("HOME"))+"/Projects/OneCrypt/keys.txt", EncryptText(decKeys, passwordPoint, password.size(), saltPoint, DEFAULT_CREDENTIALS_SIZE));
        delete[] passwordPoint;
        delete[] saltPoint;
        return {"", ""};
    }
    else{
        std::stringstream ss(decKeys);
        std::string lineHex, filePassword="", fileSalt;
        for(int i=0; i<=nrOfEntry; i++){
            std::getline(ss, lineHex);
        }
        std::string line;
        fileSalt = lineHex.substr(0, DEFAULT_CREDENTIALS_SIZE*2);
        if(lineHex.size()>DEFAULT_CREDENTIALS_SIZE*2+1){
            filePassword = lineHex.substr(DEFAULT_CREDENTIALS_SIZE*2+1, line.size()-DEFAULT_CREDENTIALS_SIZE*2-1);
        }
        std::string salt, passwordT;
        CryptoPP::HexDecoder saltDecoder(new CryptoPP::StringSink(salt));
        CryptoPP::byte *saltB = StringToByte(fileSalt);
        saltDecoder.Put(saltB, fileSalt.size());
        saltDecoder.MessageEnd();
        CryptoPP::HexDecoder passwordDecoder(new CryptoPP::StringSink(passwordT));
        CryptoPP::byte *passwordB = StringToByte(filePassword);
        passwordDecoder.Put(passwordB, filePassword.size());
        passwordDecoder.MessageEnd();
        delete[] saltB;
        delete[] passwordB;
        delete[] passwordPoint;
        delete[] saltPoint;
        return {salt, passwordT};
    }
}

// Create password file if not present
int CreateVault(){
    std::string password = getpass("Provide password for future key vault: "), repPassword = getpass("Repeat password: ");
    if(password != repPassword){
        std::cout<<"Wrong password\n";
        return 1;
    }
    else{
        CryptoPP::byte *passwordPoint = StringToByte(password);
        CryptoPP::AutoSeededRandomPool prng;
        CryptoPP::byte salt[DEFAULT_CREDENTIALS_SIZE];
        prng.GenerateBlock(salt, DEFAULT_CREDENTIALS_SIZE);
        std::string ciphertext = EncryptText("", passwordPoint, password.size(), salt, sizeof(salt));
        WriteLocalFile(std::string(getenv("HOME"))+"/Projects/OneCrypt/keys.txt", ciphertext);
        WriteLocalFile(std::string(getenv("HOME"))+"/Projects/OneCrypt/keysSalt.txt", ByteToString(salt, sizeof(salt)));
        delete[] passwordPoint;
        return 0;
    }
}

std::string EncryptText(std::string plaintext, CryptoPP::byte *passwordPoint, size_t passwordSize, CryptoPP::byte *salt, size_t saltSize){
    CryptoPP::byte key[KEY_SIZE];
    CryptoPP::byte iv[IV_SIZE];
    std::pair<CryptoPP::byte *, CryptoPP::byte *> credentials = DeriveCredentials(passwordPoint, passwordSize, salt, saltSize);
    memcpy(key, credentials.first, KEY_SIZE);
    memcpy(iv, credentials.second, IV_SIZE);
    std::string ciphertext;
    try{
        CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption e;
        e.SetKeyWithIV(key, sizeof(key), iv);
        CryptoPP::StringSource s(plaintext, true, new CryptoPP::StreamTransformationFilter(e, new CryptoPP::StringSink(ciphertext)));
    }
    catch(const CryptoPP::Exception& e){
        std::cerr << e.what() << std::endl;
        exit(1);
    }
    std::string plain;
   try
    {
        CryptoPP::CBC_Mode< CryptoPP::AES >::Decryption d;
        d.SetKeyWithIV(key, KEY_SIZE, iv);
        CryptoPP::StringSource s(ciphertext, true, new CryptoPP::StreamTransformationFilter(d, new CryptoPP::StringSink(plain)));
    }
    catch(const CryptoPP::Exception& e)
    {
        std::cerr << e.what() << std::endl;
        exit(1);
    }
    delete[] credentials.first;
    delete[] credentials.second;
    return ciphertext;
}



std::string CryptText(std::string plaintext){
    CryptoPP::AutoSeededRandomPool prng;

    CryptoPP::byte *passwordPoint;
    int passwordSize;

    std::cout << "Use random passes? [Y/n] ";
    char c;
    std::cin >> c;
    if(c=='n' || c=='N'){
        std::string passwordS = getpass("Provide file password: ");
        passwordPoint = StringToByte(passwordS);
        passwordSize = passwordS.size();
    }
    else{
        passwordPoint = new CryptoPP::byte[DEFAULT_CREDENTIALS_SIZE];
        prng.GenerateBlock(passwordPoint, DEFAULT_CREDENTIALS_SIZE);
        passwordSize = DEFAULT_CREDENTIALS_SIZE;
    }
    CryptoPP::byte salt[DEFAULT_CREDENTIALS_SIZE];
    prng.GenerateBlock(salt, DEFAULT_CREDENTIALS_SIZE);

    std::string ciphertext = EncryptText(plaintext, passwordPoint, passwordSize, salt, sizeof(salt));
    if(c=='n' || c=='N'){
        ManageVault(ByteToString(salt, sizeof(salt)));
    }
    else{
        std::string hexSalt, hexPassword;
        CryptoPP::HexEncoder saltEncoder(new CryptoPP::StringSink(hexSalt));
        saltEncoder.Put(salt, sizeof(salt));
        saltEncoder.MessageEnd();
        CryptoPP::HexEncoder passwordEncoder(new CryptoPP::StringSink(hexPassword));
        passwordEncoder.Put(passwordPoint, passwordSize);
        passwordEncoder.MessageEnd();

        std::pair <CryptoPP::byte *, CryptoPP::byte *> credentials = DeriveCredentials(passwordPoint, passwordSize, salt, DEFAULT_CREDENTIALS_SIZE);
        CryptoPP::byte *key = credentials.first, *iv = credentials.second;
        delete[] credentials.first;
        delete[] credentials.second;
        ManageVault(hexSalt + " " + hexPassword);
    }
    delete[] passwordPoint;
    return ciphertext;
}

std::string DCryptText(std::string ciphertext, CryptoPP::byte *passwordPoint, size_t passwordSize, CryptoPP::byte *saltPoint, size_t saltSize){
    std::pair <CryptoPP::byte *, CryptoPP::byte *> credentials = DeriveCredentials(passwordPoint, passwordSize, saltPoint, saltSize);
    CryptoPP::byte *key = credentials.first, *iv = credentials.second;
    std::string plaintext;
    try{
        CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption d;
        d.SetKeyWithIV(key, KEY_SIZE, iv);
        CryptoPP::StringSource s(ciphertext, true, new CryptoPP::StreamTransformationFilter(d, new CryptoPP::StringSink(plaintext)));
    }
    catch(const CryptoPP::Exception& e){
        std::cerr << e.what() << std::endl;
        exit(1);
    }
    delete[] key;
    delete[] iv;
    return plaintext;
}